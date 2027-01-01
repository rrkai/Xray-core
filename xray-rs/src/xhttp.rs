use crate::app::App;
use crate::inbound::InboundSpec;
use crate::proxy::BoxedStream;
use crate::transport::XhttpSettings;
use bytes::Bytes;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    ReadBuf,
};
use tokio::sync::{mpsc, Mutex as TokioMutex};

fn rand_range(from: usize, to: usize) -> usize {
    if to <= from {
        return from;
    }
    use rand::Rng;
    rand::thread_rng().gen_range(from..=to)
}

const HP_BITS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

fn huffman_bits_len(bytes: &[u8]) -> usize {
    let mut bits = 0usize;
    for b in bytes {
        bits += HP_BITS[*b as usize] as usize;
    }
    (bits + 7) / 8
}

fn generate_tokenish_padding(target: usize) -> String {
    const CHARSET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut n = ((target as f64) / 0.8).ceil() as usize;
    if n < 1 {
        n = 1;
    }
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let mut buf: Vec<u8> = (0..n).map(|_| CHARSET[rng.gen_range(0..62)]).collect();
    let mut adjust = b'X';
    for _ in 0..150 {
        let cur = huffman_bits_len(&buf) as isize;
        let diff = cur - target as isize;
        if diff.abs() <= 2 {
            return String::from_utf8(buf).unwrap_or_else(|_| "X".repeat(target.max(1)));
        }
        if diff < 0 {
            buf.push(adjust);
            adjust = if adjust == b'X' { b'Z' } else { b'X' };
        } else if buf.len() > 1 {
            buf.pop();
        } else {
            break;
        }
    }
    String::from_utf8(buf).unwrap_or_else(|_| "X".repeat(target.max(1)))
}

fn random_padding(cfg: &XhttpSettings) -> String {
    let (a, b) = cfg.padding_range();
    let target = rand_range(a, b);
    if cfg.x_padding_method == "tokenish" {
        return generate_tokenish_padding(target);
    }
    "X".repeat(target)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h = (bytes[i + 1] as char).to_digit(16);
            let l = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (h, l) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn query_params(query: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        out.push((percent_decode(k), percent_decode(v)));
    }
    out
}

fn query_get<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

struct H1RequestHead {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
}

impl H1RequestHead {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn headers_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
    fn cookie(&self, name: &str) -> Option<String> {
        for c in self.headers_values("cookie") {
            for part in c.split(';') {
                let p = part.trim();
                if let Some((k, v)) = p.split_once('=') {
                    if k.trim().eq_ignore_ascii_case(name) {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
        None
    }
}

#[derive(Clone, Copy, Debug)]
enum BodyFraming {
    None,
    Length(u64),
    Chunked,
}

fn body_framing(head: &H1RequestHead) -> Result<BodyFraming, String> {
    let cls = head.headers_values("content-length");
    let has_te = head
        .headers_values("transfer-encoding")
        .iter()
        .any(|v| !v.trim().is_empty());
    if has_te && !cls.is_empty() {
        return Err("Content-Length and Transfer-Encoding both present".to_string());
    }
    if has_te {
        let te = head.header("transfer-encoding").unwrap_or("").to_ascii_lowercase();
        if te.contains("chunked") {
            return Ok(BodyFraming::Chunked);
        }
        return Err("unsupported Transfer-Encoding".to_string());
    }
    if !cls.is_empty() {
        let mut parsed: Option<u64> = None;
        for raw in cls {
            for part in raw.split(',') {
                let p = part.trim();
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("invalid content-length".to_string());
                }
                let n = p.parse::<u64>().map_err(|_| "invalid content-length".to_string())?;
                if parsed.is_some_and(|prev| prev != n) {
                    return Err("conflicting Content-Length values".to_string());
                }
                parsed = Some(n);
            }
        }
        if let Some(n) = parsed {
            if n > 0 {
                return Ok(BodyFraming::Length(n));
            }
        }
    }
    Ok(BodyFraming::None)
}

async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    br: &mut R,
    max_len: usize,
) -> Result<Option<Vec<u8>>, String> {
    let limit = max_len.saturating_add(1) as u64;
    let mut line = Vec::with_capacity(128);
    let n = {
        let mut limited = (&mut *br).take(limit);
        limited
            .read_until(b'\n', &mut line)
            .await
            .map_err(|e| format!("failed to read line: {e}"))?
    };
    if n == 0 {
        return Ok(None);
    }
    if !line.ends_with(b"\n") && line.len() >= limit as usize {
        return Err("http line too long".to_string());
    }
    Ok(Some(line))
}

async fn read_h1_head<R: AsyncBufRead + Unpin>(
    br: &mut R,
    max_header_bytes: usize,
) -> Result<Option<H1RequestHead>, String> {
    let mut total = 0usize;
    let mut request_line: Option<String> = None;
    let mut headers = Vec::new();
    loop {
        let Some(raw_line) = read_line_bounded(br, max_header_bytes.min(8192)).await? else {
            return if request_line.is_none() {
                Ok(None)
            } else {
                Err("unexpected eof reading http head".to_string())
            };
        };
        if raw_line.last() == Some(&b'\n')
            && (raw_line.len() < 2 || raw_line[raw_line.len() - 2] != b'\r')
        {
            return Err("bare LF in http line".to_string());
        }
        total += raw_line.len();
        if total > max_header_bytes {
            return Err("http head too large".to_string());
        }
        let mut line = raw_line;
        while line.last() == Some(&b'\n') || line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.contains(&b'\r') || line.contains(&b'\n') {
            return Err("control line ending in http header".to_string());
        }
        if request_line.is_none() {
            if line.is_empty() {
                continue;
            }
            let s = String::from_utf8_lossy(&line).to_string();
            let mut parts = s.split_whitespace();
            let first = parts.next().unwrap_or("").to_string();
            let second = parts.next().unwrap_or("").to_string();
            let third = parts.next().unwrap_or("").to_string();
            let (method, target, version) = if first.to_ascii_uppercase().starts_with("HTTP/") {
                (second, third, first)
            } else {
                (first, second, if third.is_empty() { "HTTP/1.1".to_string() } else { third })
            };
            if method.is_empty() || target.is_empty() && !version.starts_with("HTTP/") {
                return Err("invalid http request line".to_string());
            }
            request_line = Some(method);
            headers.push((":target".to_string(), target));
            headers.push((":version".to_string(), version));
            continue;
        }
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = String::from_utf8_lossy(&line).split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let method = request_line.unwrap();
    let target = headers
        .iter()
        .find(|(k, _)| k == ":target")
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| "/".to_string());
    let version = headers
        .iter()
        .find(|(k, _)| k == ":version")
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| "HTTP/1.1".to_string());
    headers.retain(|(k, _)| !k.starts_with(':'));
    Ok(Some(H1RequestHead {
        method,
        target,
        version,
        headers,
    }))
}

fn split_target(target: &str) -> (String, String) {
    let mut t = target;
    if let Some(rest) = t.strip_prefix("http://") {
        if let Some(idx) = rest.find('/') {
            t = &rest[idx..];
        } else {
            t = "/";
        }
    } else if let Some(rest) = t.strip_prefix("https://") {
        if let Some(idx) = rest.find('/') {
            t = &rest[idx..];
        } else {
            t = "/";
        }
    }
    match t.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (t.to_string(), String::new()),
    }
}

async fn consume_line<R: AsyncBufRead + Unpin>(br: &mut R) -> Result<(), String> {
    match read_line_bounded(br, 64).await? {
        Some(l) if l == b"\r\n" => Ok(()),
        Some(_) => Err("invalid chunk trailing CRLF".to_string()),
        None => Err("unexpected eof".to_string()),
    }
}

async fn read_body_all<R: AsyncBufRead + Unpin>(
    br: &mut R,
    framing: BodyFraming,
    limit: usize,
) -> Result<Vec<u8>, String> {
    match framing {
        BodyFraming::None => Ok(Vec::new()),
        BodyFraming::Length(mut rem) => {
            if rem as usize > limit {
                return Err("too_large".to_string());
            }
            let mut out = Vec::with_capacity(rem as usize);
            let mut tmp = [0u8; 8192];
            while rem > 0 {
                let want = std::cmp::min(rem as usize, tmp.len());
                let n = br
                    .read(&mut tmp[..want])
                    .await
                    .map_err(|e| format!("failed to read body: {e}"))?;
                if n == 0 {
                    return Err("unexpected eof reading body".to_string());
                }
                out.extend_from_slice(&tmp[..n]);
                rem -= n as u64;
                if out.len() > limit {
                    return Err("too_large".to_string());
                }
            }
            Ok(out)
        }
        BodyFraming::Chunked => {
            let mut out = Vec::new();
            loop {
                let mut line = Vec::new();
                let n = br
                    .read_until(b'\n', &mut line)
                    .await
                    .map_err(|e| format!("failed to read chunk size: {e}"))?;
                if n == 0 {
                    return Err("unexpected eof reading chunk size".to_string());
                }
                let s = String::from_utf8_lossy(&line);
                let hex = s.trim().split(';').next().unwrap_or("").trim();
                let size = u64::from_str_radix(hex, 16)
                    .map_err(|_| format!("invalid chunk size '{hex}'"))?;
                if size == 0 {
                    loop {
                        let mut t = Vec::new();
                        let n = br
                            .read_until(b'\n', &mut t)
                            .await
                            .map_err(|e| format!("failed to read trailer: {e}"))?;
                        if n == 0 {
                            break;
                        }
                        let ts = String::from_utf8_lossy(&t);
                        if ts.trim().is_empty() {
                            break;
                        }
                    }
                    break;
                }
                if size > limit.saturating_sub(out.len()) as u64 {
                    return Err("too_large".to_string());
                }
                let mut rem = size;
                let mut tmp = [0u8; 8192];
                while rem > 0 {
                    let want = std::cmp::min(rem as usize, tmp.len());
                    let n = br
                        .read(&mut tmp[..want])
                        .await
                        .map_err(|e| format!("failed to read chunk: {e}"))?;
                    if n == 0 {
                        return Err("unexpected eof reading chunk".to_string());
                    }
                    out.extend_from_slice(&tmp[..n]);
                    rem -= n as u64;
                }
                consume_line(br).await?;
            }
            Ok(out)
        }
    }
}

#[derive(Clone)]
enum UploadTx {
    Bounded(mpsc::Sender<Vec<u8>>),
    Unbounded(mpsc::UnboundedSender<Vec<u8>>),
}

impl UploadTx {
    async fn send(&self, d: Vec<u8>) -> Result<(), ()> {
        match self {
            UploadTx::Bounded(tx) => tx.send(d).await.map_err(|_| ()),
            UploadTx::Unbounded(tx) => tx.send(d).map_err(|_| ()),
        }
    }
}

async fn forward_body<R: AsyncBufRead + Unpin>(
    br: &mut R,
    framing: BodyFraming,
    tx: &UploadTx,
) -> Result<(), String> {
    match framing {
        BodyFraming::None => Ok(()),
        BodyFraming::Length(mut rem) => {
            let mut tmp = [0u8; 16384];
            while rem > 0 {
                let want = std::cmp::min(rem.min(tmp.len() as u64) as usize, tmp.len());
                let n = br
                    .read(&mut tmp[..want])
                    .await
                    .map_err(|e| format!("failed to read body: {e}"))?;
                if n == 0 {
                    return Err("unexpected eof in http body".to_string());
                }
                rem -= n as u64;
                if tx.send(tmp[..n].to_vec()).await.is_err() {
                    return Ok(());
                }
            }
            Ok(())
        }
        BodyFraming::Chunked => loop {
            let Some(line) = read_line_bounded(br, 8192).await? else {
                return Err("unexpected eof reading chunk size".to_string());
            };
            if !line.ends_with(b"\r\n") {
                return Err("chunk size line without CRLF".to_string());
            }
            let s = String::from_utf8_lossy(&line);
            let hex = s.trim().split(';').next().unwrap_or("").trim();
            let size = match u64::from_str_radix(hex, 16) {
                Ok(v) => v,
                Err(_) => return Err(format!("invalid chunk size '{hex}'")),
            };
            if size == 0 {
                loop {
                    let Some(t) = read_line_bounded(br, 8192).await? else {
                        return Err("unexpected eof in trailers".to_string());
                    };
                    if t == b"\r\n" || t == b"\n" {
                        break;
                    }
                }
                return Ok(());
            }
            if size > 64 * 1024 * 1024 {
                return Err("chunk too large".to_string());
            }
            let mut rem = size;
            let mut tmp = [0u8; 16384];
            while rem > 0 {
                let want = std::cmp::min(rem as usize, tmp.len());
                let n = br
                    .read(&mut tmp[..want])
                    .await
                    .map_err(|e| format!("failed to read chunk: {e}"))?;
                if n == 0 {
                    return Err("unexpected eof in chunk".to_string());
                }
                rem -= n as u64;
                if tx.send(tmp[..n].to_vec()).await.is_err() {
                    return Ok(());
                }
            }
            consume_line(br).await?;
        },
    }
}

struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxedStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = std::cmp::min(buf.remaining(), self.prefix.len() - self.pos);
            let start = self.pos;
            let data = self.prefix[start..start + n].to_vec();
            buf.put_slice(&data);
            self.pos += n;
            if self.pos >= self.prefix.len() {
                self.prefix.clear();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct ChannelReader {
    rx: mpsc::Receiver<Vec<u8>>,
    cur: Vec<u8>,
    pos: usize,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            rx,
            cur: Vec::new(),
            pos: 0,
        }
    }
}

impl AsyncRead for ChannelReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.pos < self.cur.len() {
                let n = std::cmp::min(buf.remaining(), self.cur.len() - self.pos);
                if n == 0 {
                    return Poll::Ready(Ok(()));
                }
                let start = self.pos;
                let data = self.cur[start..start + n].to_vec();
                buf.put_slice(&data);
                self.pos += n;
                if self.pos >= self.cur.len() {
                    self.cur.clear();
                    self.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(v)) => {
                    if v.is_empty() {
                        continue;
                    }
                    self.cur = v;
                    self.pos = 0;
                }
            }
        }
    }
}

type PermitFutOut = Result<mpsc::OwnedPermit<Vec<u8>>, mpsc::error::SendError<()>>;
type PermitFut = std::pin::Pin<Box<dyn Future<Output = PermitFutOut> + Send>>;

struct ChannelWriter {
    tx: Option<mpsc::Sender<Vec<u8>>>,
    pending: Vec<u8>,
    permit_fut: Option<PermitFut>,
}

impl ChannelWriter {
    fn new(tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            tx: Some(tx),
            pending: Vec::new(),
            permit_fut: None,
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        loop {
            if self.pending.is_empty() {
                return Poll::Ready(Ok(()));
            }
            if self.permit_fut.is_none() {
                let Some(tx) = self.tx.as_ref().cloned() else {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "xhttp writer closed",
                    )));
                };
                self.permit_fut = Some(Box::pin(tx.reserve_owned()));
            }
            let fut = self.permit_fut.as_mut().unwrap();
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(permit)) => {
                    self.permit_fut = None;
                    let data = std::mem::take(&mut self.pending);
                    permit.send(data);
                }
                Poll::Ready(Err(_)) => {
                    self.permit_fut = None;
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "xhttp writer closed",
                    )));
                }
            }
        }
    }
}

impl AsyncWrite for ChannelWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.poll_drain(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(65536);
        self.pending.extend_from_slice(&buf[..take]);
        let _ = self.poll_drain(cx);
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_drain(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.poll_drain(cx) {
            Poll::Ready(Ok(())) => {
                self.tx.take();
                self.permit_fut = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

struct ChunkedWriter<W: AsyncWrite + Unpin> {
    inner: W,
    pending: Vec<u8>,
    pending_pos: usize,
    terminating: bool,
    terminated: bool,
}

impl<W: AsyncWrite + Unpin> ChunkedWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            pending: Vec::new(),
            pending_pos: 0,
            terminating: false,
            terminated: false,
        }
    }
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "chunked write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    self.pending_pos += n;
                    if self.pending_pos >= self.pending.len() {
                        self.pending.clear();
                        self.pending_pos = 0;
                        break;
                    }
                }
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ChunkedWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.terminated || self.terminating {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "chunked writer closed",
            )));
        }
        match self.poll_drain(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let mut chunk = Vec::with_capacity(buf.len() + 20);
        chunk.extend_from_slice(format!("{:x}\r\n", buf.len()).as_bytes());
        chunk.extend_from_slice(buf);
        chunk.extend_from_slice(b"\r\n");
        self.pending = chunk;
        self.pending_pos = 0;
        match self.poll_drain(cx) {
            Poll::Pending => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.poll_drain(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.terminating && !self.terminated {
            match self.poll_drain(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            self.pending = b"0\r\n\r\n".to_vec();
            self.pending_pos = 0;
            self.terminating = true;
        }
        match self.poll_drain(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        self.terminated = true;
        let res = Pin::new(&mut self.inner).poll_shutdown(cx);
        if let Poll::Ready(Ok(())) = res {
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Ready(Ok(())),
            }
        } else {
            res
        }
    }
}

type BoxedWrite = Box<dyn AsyncWrite + Unpin + Send>;

type BoxedRead = Box<dyn AsyncRead + Unpin + Send>;

pub struct TunnelStream {
    rd: BoxedRead,
    wr: BoxedWrite,
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.rd).poll_read(cx, buf)
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.wr).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.wr).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.wr).poll_shutdown(cx)
    }
}

struct UploadQueueState {
    next_seq: u64,
    pending: BTreeMap<u64, Vec<u8>>,
    pending_bytes: usize,
}

const MAX_UPLOAD_BUFFER_BYTES: usize = 4 * 1024 * 1024;

struct QueuedChannelReader {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    cur: Vec<u8>,
    pos: usize,
    queued: Arc<std::sync::atomic::AtomicUsize>,
}

impl AsyncRead for QueuedChannelReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.pos < self.cur.len() {
                let n = out.remaining().min(self.cur.len() - self.pos);
                out.put_slice(&self.cur[self.pos..self.pos + n]);
                self.pos += n;
                if self.pos >= self.cur.len() {
                    self.cur.clear();
                    self.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.rx).poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(d)) => {
                    self.queued.fetch_sub(d.len(), std::sync::atomic::Ordering::Relaxed);
                    if d.is_empty() {
                        continue;
                    }
                    self.cur = d;
                    self.pos = 0;
                }
            }
        }
    }
}

pub struct XhttpSession {
    #[allow(dead_code)]
    id: String,
    created: Instant,
    upload_tx: mpsc::UnboundedSender<Vec<u8>>,
    upload_rx: Mutex<Option<mpsc::UnboundedReceiver<Vec<u8>>>>,
    queue: tokio::sync::Mutex<UploadQueueState>,
    queued_bytes: Arc<std::sync::atomic::AtomicUsize>,
    stream_up_active: AtomicBool,
    down_app: Mutex<Option<tokio::io::DuplexStream>>,
    down_http: Mutex<Option<tokio::io::DuplexStream>>,
    started: AtomicBool,
    dispatch: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl XhttpSession {
    fn new(id: String) -> Arc<Self> {
        let (upload_tx, upload_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (down_app, down_http) = tokio::io::duplex(64 * 1024);
        Arc::new(Self {
            id,
            created: Instant::now(),
            upload_tx,
            upload_rx: Mutex::new(Some(upload_rx)),
            queue: tokio::sync::Mutex::new(UploadQueueState {
                next_seq: 0,
                pending: BTreeMap::new(),
                pending_bytes: 0,
            }),
            queued_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            stream_up_active: AtomicBool::new(false),
            down_app: Mutex::new(Some(down_app)),
            down_http: Mutex::new(Some(down_http)),
            started: AtomicBool::new(false),
            dispatch: Mutex::new(None),
        })
    }

    async fn push_packet(&self, seq: u64, payload: Vec<u8>, max_reorder: usize) -> Result<(), &'static str> {
        let mut q = self.queue.lock().await;
        if seq < q.next_seq {
            return Ok(());
        }
        let queued = self.queued_bytes.load(Ordering::Relaxed);
        if q.pending_bytes.saturating_add(queued).saturating_add(payload.len()) > MAX_UPLOAD_BUFFER_BYTES {
            return Err("queue full");
        }
        if seq > q.next_seq {
            if q.pending.len() >= max_reorder {
                return Err("reorder buffer full");
            }
            q.pending_bytes += payload.len();
            q.pending.insert(seq, payload);
            return Ok(());
        }
        let mut to_send = vec![payload];
        q.next_seq += 1;
        loop {
            let next = q.next_seq;
            match q.pending.remove(&next) {
                Some(p) => {
                    q.pending_bytes = q.pending_bytes.saturating_sub(p.len());
                    to_send.push(p);
                    q.next_seq += 1;
                }
                None => break,
            }
        }
        let total: usize = to_send.iter().map(|p| p.len()).sum();
        self.queued_bytes.fetch_add(total, Ordering::Relaxed);
        for p in to_send {
            if self.upload_tx.send(p).is_err() {
                return Err("session closed");
            }
        }
        Ok(())
    }
}

pub struct XhttpHub {
    pub cfg: XhttpSettings,
    sessions: Mutex<HashMap<String, Arc<XhttpSession>>>,
    last_sweep: Mutex<Instant>,
}

struct SessionGuard {
    hub: Arc<XhttpHub>,
    session: Arc<XhttpSession>,
    id: String,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.hub.remove(&self.id, &self.session);
    }
}

impl XhttpHub {
    pub fn new(cfg: XhttpSettings) -> Self {
        Self {
            cfg,
            sessions: Mutex::new(HashMap::new()),
            last_sweep: Mutex::new(Instant::now() - Duration::from_secs(10)),
        }
    }

    fn sweep(&self) {
        {
            let mut ls = self.last_sweep.lock().unwrap();
            if ls.elapsed() < Duration::from_secs(1) {
                return;
            }
            *ls = Instant::now();
        }
        let now = Instant::now();
        let mut map = self.sessions.lock().unwrap();
        map.retain(|_, s| {
            now.duration_since(s.created).as_secs() < 30 || s.started.load(Ordering::SeqCst)
        });
    }

    fn get_or_create(&self, id: &str) -> Option<Arc<XhttpSession>> {
        self.sweep();
        let mut map = self.sessions.lock().unwrap();
        if let Some(s) = map.get(id) {
            return Some(s.clone());
        }
        if map.len() >= 10000 {
            return None;
        }
        let s = XhttpSession::new(id.to_string());
        map.insert(id.to_string(), s.clone());
        Some(s)
    }

    fn remove(&self, id: &str, session: &Arc<XhttpSession>) {
        let mut map = self.sessions.lock().unwrap();
        if let Some(existing) = map.get(id) {
            if Arc::ptr_eq(existing, session) {
                map.remove(id);
            }
        }
    }
}

fn config_hosts(host: &str) -> Vec<String> {
    host.split(',')
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect()
}

fn normalize_request_host(request_host: &str) -> String {
    let r = request_host.trim().to_ascii_lowercase();
    if r.starts_with('[') {
        if let Some(end) = r.find(']') {
            return r[1..end].to_string();
        }
    }
    if let Some((h, _)) = r.rsplit_once(':') {
        if !h.contains(':') {
            return h.to_string();
        }
    }
    r
}

fn valid_host(request_host: &str, config_host: &str) -> bool {
    if config_host.is_empty() {
        return true;
    }
    let r = normalize_request_host(request_host);
    config_hosts(config_host)
        .iter()
        .any(|c| normalize_request_host(c) == r)
}

fn extract_padding(cfg: &XhttpSettings, head: &H1RequestHead, params: &[(String, String)]) -> Option<String> {
    let key = cfg.padding_key();
    if !cfg.x_padding_obfs_mode {
        if let Some(referer) = head.header("referer") {
            if !referer.is_empty() {
                let query = referer.split_once('?').map(|(_, q)| q).unwrap_or("");
                let rp = query_params(query);
                return query_get(&rp, "x_padding").map(|s| s.to_string());
            }
        }
        return query_get(params, "x_padding").map(|s| s.to_string());
    }
    if let Some(cookie) = head.cookie(&key) {
        if !cookie.is_empty() {
            return Some(cookie);
        }
    }
    let header = cfg.padding_header();
    if let Some(value) = head.header(&header) {
        if !value.is_empty() {
            if cfg.padding_placement() == "header" {
                return Some(value.to_string());
            }
            let query = value.split_once('?').map(|(_, q)| q).unwrap_or("");
            let vp = query_params(query);
            return query_get(&vp, &key).map(|s| s.to_string());
        }
    }
    query_get(params, &key).map(|s| s.to_string())
}

fn padding_valid(cfg: &XhttpSettings, value: Option<&str>) -> bool {
    let Some(v) = value else { return false; };
    if v.is_empty() {
        return false;
    }
    let (a, b) = cfg.padding_range();
    if cfg.x_padding_method == "tokenish" {
        let n = huffman_bits_len(v.as_bytes()) as i64;
        let f = (a as i64 - 2).max(0);
        let t = b as i64 + 2;
        return n >= f && n <= t;
    }
    let n = v.len();
    n >= a && n <= b
}

fn extract_meta(
    cfg: &XhttpSettings,
    path: &str,
    params: &[(String, String)],
    head: &H1RequestHead,
) -> (String, String) {
    let base = cfg.normalized_path();
    let rest = path.strip_prefix(&base).unwrap_or("");
    let subpath: Vec<&str> = rest.split('/').collect();
    let mut idx = 0usize;
    let mut session_id = String::new();
    let mut seq = String::new();
    match cfg.session_placement() {
        "path" => {
            if idx < subpath.len() {
                session_id = subpath[idx].to_string();
                idx += 1;
            }
        }
        "query" => {
            let key = cfg.session_key();
            session_id = query_get(params, &key).unwrap_or("").to_string();
        }
        "header" => {
            let key = cfg.session_key();
            session_id = head.header(&key).unwrap_or("").to_string();
        }
        "cookie" => {
            let key = cfg.session_key();
            session_id = head.cookie(&key).unwrap_or_default();
        }
        _ => {}
    }
    match cfg.seq_placement() {
        "path" => {
            if idx < subpath.len() {
                seq = subpath[idx].to_string();
            }
        }
        "query" => {
            let key = cfg.seq_key();
            seq = query_get(params, &key).unwrap_or("").to_string();
        }
        "header" => {
            let key = cfg.seq_key();
            seq = head.header(&key).unwrap_or("").to_string();
        }
        "cookie" => {
            let key = cfg.seq_key();
            seq = head.cookie(&key).unwrap_or_default();
        }
        _ => {}
    }
    (session_id, seq)
}

fn base_response_headers(cfg: &XhttpSettings, origin: Option<&str>) -> Vec<(String, String)> {
    let mut h = Vec::new();
    let origin_val = if let Some(o) = origin {
        if o.is_empty() { "*" } else { o }
    } else {
        "*"
    };
    h.push(("Access-Control-Allow-Origin".to_string(), origin_val.to_string()));
    if cfg.session_placement() == "cookie"
        || cfg.seq_placement() == "cookie"
        || cfg.data_placement() == "cookie"
        || (cfg.x_padding_obfs_mode && cfg.padding_placement() == "cookie")
    {
        h.push(("Access-Control-Allow-Credentials".to_string(), "true".to_string()));
    }
    h.push(("X-Padding".to_string(), random_padding(cfg)));
    h
}

fn stream_response_headers(cfg: &XhttpSettings, origin: Option<&str>) -> Vec<(String, String)> {
    let mut h = base_response_headers(cfg, origin);
    h.push(("X-Accel-Buffering".to_string(), "no".to_string()));
    h.push(("Cache-Control".to_string(), "no-store".to_string()));
    if !cfg.no_sse_header {
        h.push(("Content-Type".to_string(), "text/event-stream".to_string()));
    }
    h
}

fn options_response_headers(
    cfg: &XhttpSettings,
    head: &H1RequestHead,
) -> Vec<(String, String)> {
    let mut h = base_response_headers(cfg, head.header("origin"));
    if let Some(m) = head.header("access-control-request-method") {
        if !m.is_empty() {
            h.push(("Access-Control-Allow-Methods".to_string(), m.to_string()));
        }
    } else {
        h.push(("Access-Control-Allow-Methods".to_string(), "*".to_string()));
    }
    if let Some(rh) = head.header("access-control-request-headers") {
        if !rh.is_empty() {
            h.push(("Access-Control-Allow-Headers".to_string(), rh.to_string()));
        }
    } else {
        h.push(("Access-Control-Allow-Headers".to_string(), "*".to_string()));
    }
    h
}

fn reason_for(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

async fn write_h1_response<W: AsyncWrite + Unpin>(
    w: &mut W,
    status: u16,
    headers: &[(String, String)],
    keep_alive: bool,
    body: &[u8],
) -> Result<(), String> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", status, reason_for(status));
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    head.push_str(if keep_alive {
        "Connection: keep-alive\r\n"
    } else {
        "Connection: close\r\n"
    });
    head.push_str("\r\n");
    w.write_all(head.as_bytes())
        .await
        .map_err(|e| format!("failed writing http head: {e}"))?;
    if !body.is_empty() {
        w.write_all(body)
            .await
            .map_err(|e| format!("failed writing http body: {e}"))?;
    }
    w.flush()
        .await
        .map_err(|e| format!("failed flushing http response: {e}"))?;
    Ok(())
}

async fn write_h1_stream_head<W: AsyncWrite + Unpin>(
    w: &mut W,
    headers: &[(String, String)],
) -> Result<(), String> {
    let mut head = format!("HTTP/1.1 200 {}\r\n", reason_for(200));
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
    w.write_all(head.as_bytes())
        .await
        .map_err(|e| format!("failed writing stream head: {e}"))?;
    w.flush()
        .await
        .map_err(|e| format!("failed flushing stream head: {e}"))?;
    Ok(())
}

fn spawn_h1_body_reader(br: BufReader<tokio::io::ReadHalf<BoxedStream>>, framing: BodyFraming) -> ChannelReader {
    let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
    tokio::spawn(async move {
        let mut br = br;
        let txw = UploadTx::Bounded(tx);
        let _ = forward_body(&mut br, framing, &txw).await;
    });
    ChannelReader::new(rx)
}

async fn extract_uplink_payload(
    cfg: &XhttpSettings,
    head: &H1RequestHead,
    framing: BodyFraming,
    br: &mut BufReader<tokio::io::ReadHalf<BoxedStream>>,
) -> Result<Vec<u8>, String> {
    let placement = cfg.data_placement();
    let key = cfg.data_key();
    let mut header_payload = Vec::new();
    let mut cookie_payload = Vec::new();
    if placement == "auto" || placement == "header" {
        let mut enc = String::new();
        for i in 0..1024 {
            let name = format!("{key}-{i}");
            match head.header(&name) {
                Some(v) if !v.is_empty() => enc.push_str(v),
                _ => break,
            }
        }
        if !enc.is_empty() {
            use base64::Engine;
            header_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(enc.as_bytes())
                .map_err(|_| "invalid header payload base64".to_string())?;
        }
    }
    if placement == "auto" || placement == "cookie" {
        let mut enc = String::new();
        for i in 0..1024 {
            let name = format!("{key}_{i}");
            match head.cookie(&name) {
                Some(v) if !v.is_empty() => enc.push_str(&v),
                _ => break,
            }
        }
        if !enc.is_empty() {
            use base64::Engine;
            cookie_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(enc.as_bytes())
                .map_err(|_| "invalid cookie payload base64".to_string())?;
        }
    }
    let mut body_payload = Vec::new();
    if placement == "auto" || placement == "body" {
        body_payload = match read_body_all(br, framing, cfg.max_post_bytes()).await {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
    } else if !matches!(framing, BodyFraming::None) {
        let _ = read_body_all(br, framing, 1024 * 1024).await;
    }
    let payload = match placement {
        "header" => header_payload,
        "cookie" => cookie_payload,
        "body" => body_payload,
        _ => {
            let mut v = header_payload;
            v.extend_from_slice(&cookie_payload);
            v.extend_from_slice(&body_payload);
            v
        }
    };
    if payload.len() > cfg.max_post_bytes() {
        return Err("too_large".to_string());
    }
    Ok(payload)
}


fn effective_peer_for_head(spec: &InboundSpec, head: &H1RequestHead, peer: SocketAddr) -> SocketAddr {
    let trusted: &[String] = spec
        .stream
        .sockopt
        .as_ref()
        .map(|s| s.trusted_x_forwarded_for.as_slice())
        .unwrap_or(&[]);
    if head.header("x-forwarded-for").is_none() {
        return peer;
    }
    crate::transport::trusted_xff_peer(
        |name| head.header(name).map(|s| s.to_string()),
        |name| head.header(name).is_some(),
        trusted,
        peer,
    )
}

async fn handle_h1_connection(
    app: Arc<App>,
    spec: Arc<InboundSpec>,
    hub: Arc<XhttpHub>,
    stream: BoxedStream,
    peer: SocketAddr,
    local_addr: SocketAddr,
) -> Result<(), String> {
    let cfg = hub.cfg.clone();
    let (rh, mut wh) = tokio::io::split(stream);
    let mut br = BufReader::new(rh);
    let max_header = cfg.max_header_bytes();
    loop {
        let head = match read_h1_head(&mut br, max_header).await {
            Ok(Some(h)) => h,
            Ok(None) => return Ok(()),
            Err(e) => {
                if e.contains("too large") {
                    let _ = write_h1_response(&mut wh, 431, &[], false, &[]).await;
                }
                return Err(e);
            }
        };
        let peer = effective_peer_for_head(&spec, &head, peer);
        let keep_alive = if head.version.eq_ignore_ascii_case("HTTP/1.0") {
            head.header("connection")
                .map(|c| c.to_ascii_lowercase().contains("keep-alive"))
                .unwrap_or(false)
        } else {
            !head
                .header("connection")
                .map(|c| c.to_ascii_lowercase().contains("close"))
                .unwrap_or(false)
        };
        let origin = head.header("origin").map(|s| s.to_string());
        if head.method.eq_ignore_ascii_case("OPTIONS") {
            let hs = options_response_headers(&cfg, &head);
            write_h1_response(&mut wh, 200, &hs, keep_alive, &[]).await?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }
        if let Some(host) = head.header("host") {
            if !valid_host(host, &cfg.host) {
                write_h1_response(&mut wh, 404, &base_response_headers(&cfg, origin.as_deref()), keep_alive, &[]).await?;
                if !keep_alive {
                    return Ok(());
                }
                continue;
            }
        } else if !cfg.host.is_empty() {
            write_h1_response(&mut wh, 404, &base_response_headers(&cfg, origin.as_deref()), keep_alive, &[]).await?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }
        let (path, query) = split_target(&head.target);
        let base = cfg.normalized_path();
        if !path.starts_with(&base) {
            write_h1_response(&mut wh, 404, &base_response_headers(&cfg, origin.as_deref()), keep_alive, &[]).await?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }
        let params = query_params(&query);
        let padding = extract_padding(&cfg, &head, &params);
        if !padding_valid(&cfg, padding.as_deref()) {
            write_h1_response(&mut wh, 400, &base_response_headers(&cfg, origin.as_deref()), keep_alive, &[]).await?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }
        let (session_id, seq) = extract_meta(&cfg, &path, &params, &head);
        let mode = cfg.effective_mode().to_string();
        if session_id.is_empty()
            && mode != "auto"
            && mode != "stream-one"
            && mode != "stream-up"
        {
            write_h1_response(&mut wh, 400, &base_response_headers(&cfg, origin.as_deref()), keep_alive, &[]).await?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }
        let is_uplink = if head.method.eq_ignore_ascii_case("GET") {
            !seq.is_empty()
        } else {
            true
        };
        if is_uplink && !session_id.is_empty() {
            if seq.is_empty() {
                if mode != "auto" && mode != "stream-up" {
                    write_h1_response(&mut wh, 400, &base_response_headers(&cfg, origin.as_deref()), keep_alive, &[]).await?;
                    if !keep_alive {
                        return Ok(());
                    }
                    continue;
                }
                let Some(session) = hub.get_or_create(&session_id) else {
                    write_h1_response(&mut wh, 429, &base_response_headers(&cfg, origin.as_deref()), false, &[]).await?;
                    return Ok(());
                };
                if session.stream_up_active.swap(true, Ordering::SeqCst) {
                    write_h1_response(&mut wh, 409, &base_response_headers(&cfg, origin.as_deref()), false, &[]).await?;
                    return Ok(());
                }
                let framing = body_framing(&head)?;
                let tx = UploadTx::Unbounded(session.upload_tx.clone());
                let mut hs = base_response_headers(&cfg, origin.as_deref());
                hs.push(("X-Accel-Buffering".to_string(), "no".to_string()));
                hs.push(("Cache-Control".to_string(), "no-store".to_string()));
                write_h1_stream_head(&mut wh, &hs).await?;
                let _ = forward_body(&mut br, framing, &tx).await;
                drop(tx);
                wh.write_all(b"0\r\n\r\n")
                    .await
                    .map_err(|e| format!("failed writing stream-up trailer: {e}"))?;
                wh.flush()
                    .await
                    .map_err(|e| format!("failed flushing stream-up response: {e}"))?;
                return Ok(());
            }
            if mode != "auto" && mode != "packet-up" {
                write_h1_response(&mut wh, 400, &base_response_headers(&cfg, origin.as_deref()), keep_alive, &[]).await?;
                if !keep_alive {
                    return Ok(());
                }
                continue;
            }
            let framing = body_framing(&head)?;
            let payload = match extract_uplink_payload(&cfg, &head, framing, &mut br).await {
                Ok(p) => p,
                Err(e) => {
                    let status = if e == "too_large" { 413 } else { 400 };
                    write_h1_response(&mut wh, status, &base_response_headers(&cfg, origin.as_deref()), false, &[]).await?;
                    return Ok(());
                }
            };
            let seq_num = match seq.parse::<u64>() {
                Ok(v) => v,
                Err(_) => {
                    write_h1_response(&mut wh, 500, &base_response_headers(&cfg, origin.as_deref()), false, &[]).await?;
                    return Ok(());
                }
            };
            let Some(session) = hub.get_or_create(&session_id) else {
                write_h1_response(&mut wh, 429, &base_response_headers(&cfg, origin.as_deref()), false, &[]).await?;
                return Ok(());
            };
            if session.push_packet(seq_num, payload, cfg.max_buffered_posts().saturating_mul(2).max(32)).await.is_err() {
                write_h1_response(&mut wh, 409, &base_response_headers(&cfg, origin.as_deref()), false, &[]).await?;
                return Ok(());
            }
            let hs = base_response_headers(&cfg, origin.as_deref());
            write_h1_response(&mut wh, 200, &hs, keep_alive, &[]).await?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }
        if head.method.eq_ignore_ascii_case("GET") || session_id.is_empty() {
            if session_id.is_empty() {
                let framing = body_framing(&head)?;
                let hs = stream_response_headers(&cfg, origin.as_deref());
                write_h1_stream_head(&mut wh, &hs).await?;
                let rd = spawn_h1_body_reader(br, framing);
                let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
                let writer_task = tokio::spawn(async move {
                    let mut cw = ChunkedWriter::new(wh);
                    while let Some(chunk) = rx.recv().await {
                        if cw.write_all(&chunk).await.is_err() {
                            break;
                        }
                        let _ = cw.flush().await;
                    }
                    let _ = cw.shutdown().await;
                });
                let tunnel = TunnelStream {
                    rd: Box::new(rd),
                    wr: Box::new(ChannelWriter::new(tx)),
                };
                let _ = crate::inbound::dispatch_inbound(
                    app.clone(),
                    spec.clone(),
                    Box::new(tunnel),
                    peer,
                    local_addr,
                    None,
                    None,
                )
                .await;
                let _ = writer_task.await;
                return Ok(());
            }
            let Some(session) = hub.get_or_create(&session_id) else {
                write_h1_response(&mut wh, 429, &base_response_headers(&cfg, origin.as_deref()), false, &[]).await?;
                return Ok(());
            };
            let http_side_opt = { let mut g = session.down_http.lock().unwrap(); g.take() };
            let http_side = match http_side_opt {
                Some(v) => v,
                None => {
                    write_h1_response(&mut wh, 409, &base_response_headers(&cfg, origin.as_deref()), false, &[]).await?;
                    return Ok(());
                }
            };
            if !session.started.swap(true, Ordering::SeqCst) {
                let rx = session.upload_rx.lock().unwrap().take();
                let wr = session.down_app.lock().unwrap().take();
                if let (Some(rx), Some(wr)) = (rx, wr) {
                    let stream = TunnelStream {
                        rd: Box::new(QueuedChannelReader { rx, cur: Vec::new(), pos: 0, queued: session.queued_bytes.clone() }),
                        wr: Box::new(wr),
                    };
                    let app2 = app.clone();
                    let spec2 = spec.clone();
                    let hub2 = hub.clone();
                    let sess2 = session.clone();
                    let sid = session_id.clone();
                    let handle = tokio::spawn(async move {
                        let _g = SessionGuard {
                            hub: hub2,
                            session: sess2,
                            id: sid,
                        };
                        if let Err(e) = crate::inbound::dispatch_inbound(
                            app2,
                            spec2,
                            Box::new(stream),
                            peer,
                            local_addr,
                            None,
                            None,
                        )
                        .await
                        {
                            crate::log_debug!("xhttp stream from {} ended: {}", peer, e);
                        }
                    });
                    *session.dispatch.lock().unwrap() = Some(handle);
                } else {
                    write_h1_response(&mut wh, 409, &base_response_headers(&cfg, origin.as_deref()), false, &[]).await?;
                    return Ok(());
                }
            }
            let hs = stream_response_headers(&cfg, origin.as_deref());
            write_h1_stream_head(&mut wh, &hs).await?;
            let mut cw = ChunkedWriter::new(wh);
            let mut http_side = http_side;
            let mut buf = [0u8; 16384];
            loop {
                match http_side.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if cw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        let _ = cw.flush().await;
                    }
                }
            }
            let _ = cw.shutdown().await;
            if let Some(h) = session.dispatch.lock().unwrap().take() {
                h.abort();
            }
            hub.remove(&session_id, &session);
            return Ok(());
        }
        write_h1_response(&mut wh, 405, &base_response_headers(&cfg, origin.as_deref()), false, &[]).await?;
        return Ok(());
    }
}

struct H2Writer {
    send: h2::SendStream<Bytes>,
    ended: bool,
}

impl H2Writer {
    fn new(send: h2::SendStream<Bytes>) -> Self {
        Self { send, ended: false }
    }
}

impl AsyncWrite for H2Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.ended {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "h2 stream ended",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(buf.len());
        let mut cap = self.send.capacity();
        if cap == 0 {
            match self.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "h2 stream ended",
                    )))
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        e.to_string(),
                    )))
                }
                Poll::Ready(Some(Ok(_))) => cap = self.send.capacity(),
            }
        }
        let take = buf.len().min(cap);
        if take == 0 {
            return Poll::Pending;
        }
        match self.send.send_data(Bytes::copy_from_slice(&buf[..take]), false) {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(e) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                e.to_string(),
            ))),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if !self.ended {
            self.ended = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

struct H2BodyReader {
    recv: Option<h2::RecvStream>,
    cur: Bytes,
    pos: usize,
    eof: bool,
}

impl H2BodyReader {
    fn new(recv: h2::RecvStream) -> Self {
        Self {
            recv: Some(recv),
            cur: Bytes::new(),
            pos: 0,
            eof: false,
        }
    }
}

impl AsyncRead for H2BodyReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.pos < self.cur.len() {
                let n = std::cmp::min(buf.remaining(), self.cur.len() - self.pos);
                if n == 0 {
                    return Poll::Ready(Ok(()));
                }
                buf.put_slice(&self.cur[self.pos..self.pos + n]);
                self.pos += n;
                if self.pos >= self.cur.len() {
                    self.cur = Bytes::new();
                    self.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            let poll = match self.recv.as_mut() {
                Some(recv) => recv.poll_data(cx),
                None => {
                    self.eof = true;
                    continue;
                }
            };
            match poll {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if let Some(recv) = self.recv.as_mut() {
                        let _ = recv.flow_control().release_capacity(chunk.len());
                    }
                    self.cur = chunk;
                    self.pos = 0;
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        e.to_string(),
                    )))
                }
            }
        }
    }
}

fn h2_request_to_head(request: &http::Request<h2::RecvStream>) -> H1RequestHead {
    let method = request.method().as_str().to_string();
    let target = request
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let mut headers = Vec::new();
    for (k, v) in request.headers() {
        if let Ok(s) = v.to_str() {
            headers.push((k.as_str().to_string(), s.to_string()));
        }
    }
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        if let Some(auth) = request.uri().authority() {
            headers.push(("host".to_string(), auth.as_str().to_string()));
        }
    }
    H1RequestHead {
        method,
        target,
        version: "HTTP/2.0".to_string(),
        headers,
    }
}

fn h2_response(status: u16, headers: &[(String, String)]) -> http::Response<()> {
    let mut b = http::Response::builder().status(status);
    for (k, v) in headers {
        b = b.header(k.as_str(), v.as_str());
    }
    b.body(()).unwrap_or_else(|_| http::Response::new(()))
}

async fn forward_h2_body_to_tx(
    mut recv: h2::RecvStream,
    tx: &UploadTx,
) -> Result<(), String> {
    loop {
        match std::future::poll_fn(|cx| recv.poll_data(cx)).await {
            None => return Ok(()),
            Some(Ok(chunk)) => {
                let _ = recv.flow_control().release_capacity(chunk.len());
                if !chunk.is_empty() {
                    if tx.send(chunk.to_vec()).await.is_err() {
                        return Ok(());
                    }
                }
            }
            Some(Err(e)) => return Err(format!("failed reading h2 body: {e}")),
        }
    }
}

fn spawn_h2_body_reader(recv: h2::RecvStream) -> ChannelReader {
    let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
    tokio::spawn(async move {
        let _ = forward_h2_body_to_tx(recv, &UploadTx::Bounded(tx)).await;
    });
    ChannelReader::new(rx)
}

async fn read_h2_body_all(recv: h2::RecvStream, limit: usize) -> Result<Vec<u8>, String> {
    let mut recv = recv;
    let mut out = Vec::new();
    loop {
        match std::future::poll_fn(|cx| recv.poll_data(cx)).await {
            None => return Ok(out),
            Some(Ok(chunk)) => {
                let _ = recv.flow_control().release_capacity(chunk.len());
                if chunk.len() > limit.saturating_sub(out.len()) {
                    return Err("too_large".to_string());
                }
                out.extend_from_slice(&chunk);
            }
            Some(Err(e)) => return Err(format!("failed reading h2 body: {e}")),
        }
    }
}

async fn handle_h2_request(
    app: Arc<App>,
    spec: Arc<InboundSpec>,
    hub: Arc<XhttpHub>,
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    peer: SocketAddr,
    local_addr: SocketAddr,
) {
    let cfg = hub.cfg.clone();
    let head = h2_request_to_head(&request);
    let peer = effective_peer_for_head(&spec, &head, peer);
    let origin = head.header("origin").map(|s| s.to_string());
    if head.method.eq_ignore_ascii_case("OPTIONS") {
        let hs = options_response_headers(&cfg, &head);
        let _ = respond.send_response(h2_response(200, &hs), true);
        return;
    }
    if let Some(host) = head.header("host") {
        if !valid_host(host, &cfg.host) {
            let _ = respond.send_response(h2_response(404, &base_response_headers(&cfg, origin.as_deref())), true);
            return;
        }
    } else if !cfg.host.is_empty() {
        let _ = respond.send_response(h2_response(404, &base_response_headers(&cfg, origin.as_deref())), true);
        return;
    }
    let (path, query) = split_target(&head.target);
    if !path.starts_with(&cfg.normalized_path()) {
        let _ = respond.send_response(h2_response(404, &base_response_headers(&cfg, origin.as_deref())), true);
        return;
    }
    let params = query_params(&query);
    let padding = extract_padding(&cfg, &head, &params);
    if !padding_valid(&cfg, padding.as_deref()) {
        let _ = respond.send_response(h2_response(400, &base_response_headers(&cfg, origin.as_deref())), true);
        return;
    }
    let (session_id, seq) = extract_meta(&cfg, &path, &params, &head);
    let mode = cfg.effective_mode().to_string();
    if session_id.is_empty() && mode != "auto" && mode != "stream-one" && mode != "stream-up" {
        let _ = respond.send_response(h2_response(400, &base_response_headers(&cfg, origin.as_deref())), true);
        return;
    }
    let is_uplink = if head.method.eq_ignore_ascii_case("GET") {
        !seq.is_empty()
    } else {
        true
    };
    let recv = request.into_body();
    if is_uplink && !session_id.is_empty() {
        if seq.is_empty() {
            if mode != "auto" && mode != "stream-up" {
                let _ = respond.send_response(h2_response(400, &base_response_headers(&cfg, origin.as_deref())), true);
                return;
            }
            let Some(session) = hub.get_or_create(&session_id) else {
                let _ = respond.send_response(h2_response(429, &base_response_headers(&cfg, origin.as_deref())), true);
                return;
            };
            if session.stream_up_active.swap(true, Ordering::SeqCst) {
                let _ = respond.send_response(h2_response(409, &base_response_headers(&cfg, origin.as_deref())), true);
                return;
            }
            let tx = UploadTx::Unbounded(session.upload_tx.clone());
            let mut hs = base_response_headers(&cfg, origin.as_deref());
            hs.push(("x-accel-buffering".to_string(), "no".to_string()));
            hs.push(("cache-control".to_string(), "no-store".to_string()));
            match respond.send_response(h2_response(200, &hs), false) {
                Ok(mut resp_send) => {
                    let _ = forward_h2_body_to_tx(recv, &tx).await;
                    drop(tx);
                    let _ = resp_send.send_data(Bytes::new(), true);
                }
                Err(_) => return,
            }
            return;
        }
        if mode != "auto" && mode != "packet-up" {
            let _ = respond.send_response(h2_response(400, &base_response_headers(&cfg, origin.as_deref())), true);
            return;
        }
        let body = match read_h2_body_all(recv, cfg.max_post_bytes()).await {
            Ok(v) => v,
            Err(e) => {
                let status = if e == "too_large" { 413 } else { 400 };
                let _ = respond.send_response(h2_response(status, &base_response_headers(&cfg, origin.as_deref())), true);
                return;
            }
        };
        let payload = extract_payload_from_headers(&cfg, &head, body);
        let seq_num = match seq.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                let _ = respond.send_response(h2_response(500, &base_response_headers(&cfg, origin.as_deref())), true);
                return;
            }
        };
        let Some(session) = hub.get_or_create(&session_id) else {
            let _ = respond.send_response(h2_response(429, &base_response_headers(&cfg, origin.as_deref())), true);
            return;
        };
        if session.push_packet(seq_num, payload, cfg.max_buffered_posts().saturating_mul(2).max(32)).await.is_err() {
            let _ = respond.send_response(h2_response(409, &base_response_headers(&cfg, origin.as_deref())), true);
            return;
        }
        let hs = base_response_headers(&cfg, origin.as_deref());
        let _ = respond.send_response(h2_response(200, &hs), true);
        return;
    }
    if head.method.eq_ignore_ascii_case("GET") || session_id.is_empty() {
        if session_id.is_empty() {
            let hs = stream_response_headers(&cfg, origin.as_deref());
            let send = match respond.send_response(h2_response(200, &hs), false) {
                Ok(s) => s,
                Err(_) => return,
            };
            let rd = spawn_h2_body_reader(recv);
            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
            let app2 = app.clone();
            let spec2 = spec.clone();
            let writer_task = tokio::spawn(async move {
                let mut wr = H2Writer::new(send);
                while let Some(chunk) = rx.recv().await {
                    if wr.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = wr.shutdown().await;
            });
            let tunnel = TunnelStream {
                rd: Box::new(rd),
                wr: Box::new(ChannelWriter::new(tx)),
            };
            let _ = crate::inbound::dispatch_inbound(
                app2,
                spec2,
                Box::new(tunnel),
                peer,
                local_addr,
                None,
                None,
            )
            .await;
            let _ = writer_task.await;
            return;
        }
        let Some(session) = hub.get_or_create(&session_id) else {
            let _ = respond.send_response(h2_response(429, &base_response_headers(&cfg, origin.as_deref())), true);
            return;
        };
        let http_side_opt = { let mut g = session.down_http.lock().unwrap(); g.take() };
        let http_side = match http_side_opt {
            Some(v) => v,
            None => {
                let _ = respond.send_response(h2_response(409, &base_response_headers(&cfg, origin.as_deref())), true);
                return;
            }
        };
        if !session.started.swap(true, Ordering::SeqCst) {
            let rx = session.upload_rx.lock().unwrap().take();
            let wr = session.down_app.lock().unwrap().take();
            if let (Some(rx), Some(wr)) = (rx, wr) {
                let stream = TunnelStream {
                    rd: Box::new(QueuedChannelReader { rx, cur: Vec::new(), pos: 0, queued: session.queued_bytes.clone() }),
                    wr: Box::new(wr),
                };
                let app2 = app.clone();
                let spec2 = spec.clone();
                let hub2 = hub.clone();
                let sess2 = session.clone();
                let sid = session_id.clone();
                let handle = tokio::spawn(async move {
                    let _g = SessionGuard {
                        hub: hub2,
                        session: sess2,
                        id: sid,
                    };
                    if let Err(e) = crate::inbound::dispatch_inbound(
                        app2,
                        spec2,
                        Box::new(stream),
                        peer,
                        local_addr,
                        None,
                        None,
                    )
                    .await
                    {
                        crate::log_debug!("xhttp stream from {} ended: {}", peer, e);
                    }
                });
                *session.dispatch.lock().unwrap() = Some(handle);
            } else {
                let _ = respond.send_response(h2_response(409, &base_response_headers(&cfg, origin.as_deref())), true);
                return;
            }
        }
        let hs = stream_response_headers(&cfg, origin.as_deref());
        let send = match respond.send_response(h2_response(200, &hs), false) {
            Ok(s) => s,
            Err(_) => return,
        };
        let mut wr = H2Writer::new(send);
        let mut http_side = http_side;
        let mut buf = [0u8; 16384];
        loop {
            match http_side.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if wr.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
        if let Some(h) = session.dispatch.lock().unwrap().take() {
            h.abort();
        }
        hub.remove(&session_id, &session);
        return;
    }
    let _ = respond.send_response(h2_response(405, &base_response_headers(&cfg, origin.as_deref())), true);
}

fn extract_payload_from_headers(
    cfg: &XhttpSettings,
    head: &H1RequestHead,
    body: Vec<u8>,
) -> Vec<u8> {
    let placement = cfg.data_placement();
    let key = cfg.data_key();
    let mut header_payload = Vec::new();
    let mut cookie_payload = Vec::new();
    if placement == "auto" || placement == "header" {
        let mut enc = String::new();
        for i in 0..1024 {
            let name = format!("{key}-{i}");
            match head.header(&name) {
                Some(v) if !v.is_empty() => enc.push_str(v),
                _ => break,
            }
        }
        if !enc.is_empty() {
            use base64::Engine;
            if let Ok(v) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(enc.as_bytes()) {
                header_payload = v;
            }
        }
    }
    if placement == "auto" || placement == "cookie" {
        let mut enc = String::new();
        for i in 0..1024 {
            let name = format!("{key}_{i}");
            match head.cookie(&name) {
                Some(v) if !v.is_empty() => enc.push_str(&v),
                _ => break,
            }
        }
        if !enc.is_empty() {
            use base64::Engine;
            if let Ok(v) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(enc.as_bytes()) {
                cookie_payload = v;
            }
        }
    }
    match placement {
        "header" => header_payload,
        "cookie" => cookie_payload,
        "body" => body,
        _ => {
            let mut v = header_payload;
            v.extend_from_slice(&cookie_payload);
            v.extend_from_slice(&body);
            v
        }
    }
}

async fn handle_h2_connection(
    app: Arc<App>,
    spec: Arc<InboundSpec>,
    hub: Arc<XhttpHub>,
    stream: BoxedStream,
    peer: SocketAddr,
    local_addr: SocketAddr,
) -> Result<(), String> {
    let mut conn = h2::server::handshake(stream)
        .await
        .map_err(|e| format!("xhttp h2 handshake failed: {e}"))?;
    while let Some(req_res) = conn.accept().await {
        let (request, respond) = match req_res {
            Ok(v) => v,
            Err(e) => return Err(format!("xhttp h2 accept failed: {e}")),
        };
        let app2 = app.clone();
        let spec2 = spec.clone();
        let hub2 = hub.clone();
        tokio::spawn(async move {
            handle_h2_request(app2, spec2, hub2, request, respond, peer, local_addr).await;
        });
    }
    Ok(())
}

pub async fn serve_xhttp_inbound(
    app: Arc<App>,
    spec: Arc<InboundSpec>,
    hub: Arc<XhttpHub>,
    mut stream: BoxedStream,
    peer: SocketAddr,
    local_addr: SocketAddr,
    alpn: Option<String>,
) -> Result<(), String> {
    let use_h2 = match alpn.as_deref() {
        Some("h2") => true,
        Some("http/1.1") => false,
        _ => {
            let mut prefix = [0u8; 4];
            let mut got = 0usize;
            while got < 4 {
                let n = stream
                    .read(&mut prefix[got..])
                    .await
                    .map_err(|e| format!("xhttp protocol probe failed: {e}"))?;
                if n == 0 {
                    return Err("xhttp connection closed during probe".to_string());
                }
                got += n;
            }
            let is_h2 = &prefix == b"PRI ";
            let pref = PrefixedStream {
                prefix: prefix.to_vec(),
                pos: 0,
                inner: stream,
            };
            let wrapped: BoxedStream = Box::new(pref);
            return if is_h2 {
                handle_h2_connection(app, spec, hub, wrapped, peer, local_addr).await
            } else {
                handle_h1_connection(app, spec, hub, wrapped, peer, local_addr).await
            };
        }
    };
    if !use_h2 {
        // Ensure the stream is wrapped/handled directly.
        return handle_h1_connection(app, spec, hub, stream, peer, local_addr).await;
    }
    handle_h2_connection(app, spec, hub, stream, peer, local_addr).await
}

use crate::net::{Address, Destination};
use crate::transport::StreamSpec;

fn addr_string(a: &Address) -> String {
    match a {
        Address::Domain(d) => d.clone(),
        Address::Ip(ip) => ip.to_string(),
    }
}

fn bracket_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn request_host(cfg: &XhttpSettings, spec: &StreamSpec, dest: &Address) -> String {
    if !cfg.host.is_empty() {
        return cfg.host.clone();
    }
    if spec.security == "tls" {
        if let Some(name) = spec.tls.as_ref().and_then(|t| t.server_name.clone()) {
            if !name.is_empty() {
                return name;
            }
        }
    }
    addr_string(dest)
}

fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some(item) = headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
        item.1 = value.to_string();
    } else {
        headers.push((name.to_string(), value.to_string()));
    }
}

fn has_header(headers: &[(String, String)], name: &str) -> bool {
    headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
}

fn append_cookie(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some(item) = headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
    {
        if !item.1.is_empty() {
            item.1.push_str("; ");
        }
        item.1.push_str(&format!("{name}={value}"));
    } else {
        headers.push(("Cookie".to_string(), format!("{name}={value}")));
    }
}

fn append_query(query: &mut String, key: &str, value: &str) {
    if !query.is_empty() {
        query.push('&');
    }
    query.push_str(key);
    query.push('=');
    query.push_str(value);
}

fn append_path(path: &mut String, value: &str) {
    if path.ends_with('/') {
        path.push_str(value);
    } else {
        path.push('/');
        path.push_str(value);
    }
}

fn apply_meta(
    path: &mut String,
    query: &mut String,
    headers: &mut Vec<(String, String)>,
    placement: &str,
    key: &str,
    value: &str,
) {
    match placement {
        "path" => append_path(path, value),
        "query" => append_query(query, key, value),
        "header" => set_header(headers, key, value),
        "cookie" => append_cookie(headers, key, value),
        _ => append_path(path, value),
    }
}

fn uplink_chunk_size(cfg: &XhttpSettings, placement: &str) -> (usize, usize) {
    if cfg.uplink_chunk_size.0 > 0 && cfg.uplink_chunk_size.1 > 0 {
        let mut a = cfg.uplink_chunk_size.0 as usize;
        let mut b = cfg.uplink_chunk_size.1 as usize;
        if a > b {
            std::mem::swap(&mut a, &mut b);
        }
        if a < 64 {
            a = 64;
            if b < 64 {
                b = 64;
            }
        }
        return (a, b);
    }
    match placement {
        "cookie" => (2048, 3072),
        "header" => (3000, 4000),
        _ => {
            let n = cfg.max_post_bytes();
            (n, n)
        }
    }
}

struct BuiltRequest {
    method: String,
    scheme: String,
    host: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
}

fn build_xhttp_request(
    cfg: &XhttpSettings,
    spec: &StreamSpec,
    dest: &Address,
    method: &str,
    session_id: Option<&str>,
    seq: Option<&str>,
    payload: Option<&[u8]>,
    stream_body: bool,
) -> BuiltRequest {
    let scheme = if spec.security == "tls" {
        "https"
    } else {
        "http"
    };
    let host = request_host(cfg, spec, dest);
    let mut path = cfg.normalized_path();
    let mut query = cfg.normalized_query();
    let mut headers: Vec<(String, String)> = Vec::new();
    for (k, v) in &cfg.headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        set_header(&mut headers, k, v);
    }
    if !has_header(&headers, "user-agent") {
        headers.push((
            "User-Agent".to_string(),
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36".to_string(),
        ));
    }
    if !has_header(&headers, "accept") {
        headers.push(("Accept".to_string(), "*/*".to_string()));
    }
    let mut body = None;
    if let Some(data) = payload {
        let placement = cfg.data_placement().to_string();
        let key = cfg.data_key();
        if placement == "header" || placement == "cookie" {
            use base64::Engine;
            let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data);
            let (a, b) = uplink_chunk_size(cfg, &placement);
            let mut idx = 0usize;
            let mut chunk_no = 0usize;
            while idx < encoded.len() {
                let want = rand_range(a, b).max(1);
                let end = std::cmp::min(encoded.len(), idx + want);
                let chunk = &encoded[idx..end];
                if placement == "header" {
                    set_header(&mut headers, &format!("{key}-{chunk_no}"), chunk);
                } else {
                    append_cookie(&mut headers, &format!("{key}_{chunk_no}"), chunk);
                }
                idx = end;
                chunk_no += 1;
            }
        } else {
            body = Some(data.to_vec());
        }
    }
    let pad = random_padding(cfg);
    let raw_url = format!("{scheme}://{host}{path}");
    if cfg.x_padding_obfs_mode {
        let key = cfg.padding_key();
        let header_name = cfg.padding_header();
        match cfg.padding_placement().as_str() {
            "header" => set_header(&mut headers, &header_name, &pad),
            "query" => append_query(&mut query, &key, &pad),
            "cookie" => append_cookie(&mut headers, &key, &pad),
            _ => set_header(&mut headers, &header_name, &format!("{raw_url}?{key}={pad}")),
        }
    } else {
        set_header(&mut headers, "Referer", &format!("{raw_url}?x_padding={pad}"));
    }
    if let Some(sid) = session_id {
        if !sid.is_empty() {
            apply_meta(
                &mut path,
                &mut query,
                &mut headers,
                cfg.session_placement(),
                &cfg.session_key(),
                sid,
            );
        }
    }
    if let Some(seq_str) = seq {
        if !seq_str.is_empty() {
            apply_meta(
                &mut path,
                &mut query,
                &mut headers,
                cfg.seq_placement(),
                &cfg.seq_key(),
                seq_str,
            );
        }
    }
    if stream_body && !cfg.no_grpc_header {
        set_header(&mut headers, "Content-Type", "application/grpc");
    }
    BuiltRequest {
        method: method.to_ascii_uppercase(),
        scheme: scheme.to_string(),
        host,
        path,
        query,
        headers,
        body,
    }
}

enum H1BodyMode {
    None,
    Chunked,
    Length(usize),
}

fn build_h1_head(req: &BuiltRequest, mode: H1BodyMode, close_conn: bool) -> Vec<u8> {
    let mut q = String::new();
    if !req.query.is_empty() {
        q.push('?');
        q.push_str(&req.query);
    }
    let mut s = format!(
        "{} {}{} HTTP/1.1\r\nHost: {}\r\n",
        req.method, req.path, q, req.host
    );
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("transfer-encoding")
            || k.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    match mode {
        H1BodyMode::Chunked => s.push_str("Transfer-Encoding: chunked\r\n"),
        H1BodyMode::Length(n) => {
            if n > 0 || !req.method.eq_ignore_ascii_case("GET") {
                s.push_str(&format!("Content-Length: {n}\r\n"));
            }
        }
        H1BodyMode::None => {}
    }
    if close_conn {
        s.push_str("Connection: close\r\n");
    }
    s.push_str("\r\n");
    s.into_bytes()
}

fn build_h2_request(req: &BuiltRequest) -> Result<http::Request<()>, String> {
    let mut q = String::new();
    if !req.query.is_empty() {
        q.push('?');
        q.push_str(&req.query);
    }
    let authority = bracket_host(&req.host);
    let uri = format!("{}://{}{}{}", req.scheme, authority, req.path, q);
    let mut builder = http::Request::builder()
        .method(req.method.as_str())
        .uri(&uri);
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("transfer-encoding")
            || k.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        builder = builder.header(k.as_str(), v.as_str());
    }
    builder
        .body(())
        .map_err(|e| format!("failed to build h2 request {uri}: {e}"))
}

fn http_version_is_h2(spec: &StreamSpec) -> Result<bool, String> {
    if spec.security != "tls" {
        return Ok(false);
    }
    let alpn = spec
        .tls
        .as_ref()
        .map(|t| t.alpn.clone())
        .unwrap_or_default();
    if alpn.len() == 1 {
        let a = alpn[0].to_ascii_lowercase();
        if a == "http/1.1" {
            return Ok(false);
        }
        if a == "h3" {
            return Err("xhttp over h3 is not implemented".to_string());
        }
    }
    Ok(true)
}

fn adjusted_http_spec(spec: &StreamSpec, http2: bool) -> StreamSpec {
    let mut s = spec.clone();
    s.network = "tcp".to_string();
    if s.security == "tls" {
        let tls = s.tls.get_or_insert_with(Default::default);
        if http2 {
            if tls.alpn.is_empty() {
                tls.alpn = vec!["h2".to_string(), "http/1.1".to_string()];
            } else if !tls.alpn.iter().any(|a| a.eq_ignore_ascii_case("h2")) {
                tls.alpn.insert(0, "h2".to_string());
            }
        } else {
            tls.alpn = vec!["http/1.1".to_string()];
        }
    }
    s
}

async fn open_http_stream(
    server: &Destination,
    tls_spec: &StreamSpec,
    env: &crate::outbound::DialEnv,
) -> Result<BoxedStream, String> {
    tokio::time::timeout(
        Duration::from_secs(20),
        crate::outbound::connect_server(server, tls_spec, env),
    )
    .await
    .map_err(|_| "xhttp connect timeout".to_string())?
}

#[derive(Clone)]
enum ClientBackend {
    H1 {
        server: Destination,
        tls_spec: StreamSpec,
        env: crate::outbound::DialEnv,
        slot: Option<Arc<TokioMutex<Option<H1PacketConn>>>>,
    },
    H2 {
        send: h2::client::SendRequest<Bytes>,
    },
}

async fn read_h1_status<R: AsyncBufRead + Unpin>(
    br: &mut R,
) -> Result<(u16, H1RequestHead, BodyFraming), String> {
    let head = tokio::time::timeout(Duration::from_secs(15), read_h1_head(br, 65536))
        .await
        .map_err(|_| "http response head read timeout".to_string())??
        .ok_or_else(|| "eof reading http response head".to_string())?;
    let status = head
        .method
        .parse::<u16>()
        .map_err(|_| format!("invalid http response status {}", head.method))?;
    let framing = body_framing(&head)?;
    Ok((status, head, framing))
}

async fn open_h1_get_reader(
    backend: &ClientBackend,
    cfg: &XhttpSettings,
    spec: &StreamSpec,
    dest: &Address,
    session_id: &str,
) -> Result<BoxedRead, String> {
    let req = build_xhttp_request(cfg, spec, dest, "GET", Some(session_id), None, None, false);
    match backend {
        ClientBackend::H1 { server, tls_spec, env, .. } => {
            let s = open_http_stream(server, tls_spec, env).await?;
            let (rh, mut wh) = tokio::io::split(s);
            let head = build_h1_head(&req, H1BodyMode::None, true);
            wh.write_all(&head)
                .await
                .map_err(|e| format!("failed writing xhttp get head: {e}"))?;
            wh.flush()
                .await
                .map_err(|e| format!("failed flushing xhttp get head: {e}"))?;
            let mut br = BufReader::new(rh);
            let (status, resp_head, framing) = read_h1_status(&mut br).await?;
            if status != 200 {
                return Err(format!("xhttp get returned status {status}"));
            }
            if resp_head
                .header("connection")
                .map(|v| v.to_ascii_lowercase().contains("close"))
                .unwrap_or(false)
            {
                // The body still streams until EOF; our pump owns the socket.
            }
            let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
            tokio::spawn(async move {
                let mut br = br;
                let txw = UploadTx::Bounded(tx);
                let _ = forward_body(&mut br, framing, &txw).await;
            });
            Ok(Box::new(ChannelReader::new(rx)))
        }
        ClientBackend::H2 { send } => {
            let http_req = build_h2_request(&req)?;
            let mut send = send.clone();
            let (fut, _stream) = send
                .send_request(http_req, true)
                .map_err(|e| format!("xhttp h2 get failed: {e}"))?;
            let resp = fut
                .await
                .map_err(|e| format!("xhttp h2 get response failed: {e}"))?;
            if resp.status() != http::StatusCode::OK {
                return Err(format!("xhttp h2 get returned status {}", resp.status()));
            }
            Ok(Box::new(H2BodyReader::new(resp.into_body())))
        }
    }
}

async fn send_h1_packet(
    conn: &mut Option<H1PacketConn>,
    backend: &ClientBackend,
    cfg: &XhttpSettings,
    spec: &StreamSpec,
    dest: &Address,
    session_id: &str,
    seq: u64,
    chunk: &[u8],
) -> Result<(), String> {
    let method = cfg.uplink_method();
    let req = build_xhttp_request(cfg, spec, dest, &method, Some(session_id), Some(&seq.to_string()), Some(chunk), false);
    match backend {
        ClientBackend::H2 { send } => {
            let body = req.body.clone();
            let http_req = build_h2_request(&req)?;
            let mut sender = send.clone();
            let (fut, mut stream) = sender
                .send_request(http_req, body.is_none())
                .map_err(|e| format!("xhttp h2 packet send failed: {e}"))?;
            if let Some(b) = body {
                stream
                    .send_data(Bytes::from(b), true)
                    .map_err(|e| format!("xhttp h2 packet body failed: {e}"))?;
            }
            let resp = fut
                .await
                .map_err(|e| format!("xhttp h2 packet response failed: {e}"))?;
            if resp.status() != http::StatusCode::OK {
                return Err(format!("xhttp h2 packet returned status {}", resp.status()));
            }
            let mut recv = resp.into_body();
            while let Some(res) = std::future::poll_fn(|cx| recv.poll_data(cx)).await {
                match res {
                    Ok(chunk) => {
                        let _ = recv.flow_control().release_capacity(chunk.len());
                    }
                    Err(_) => break,
                }
            }
            Ok(())
        }
        ClientBackend::H1 { server, tls_spec, env, slot } => {
            if let Some(slot) = slot {
                let mut guard = slot.lock().await;
                return send_h1_packet_conn(
                    &mut guard, server, tls_spec, env, &req,
                )
                .await;
            }
            send_h1_packet_conn(conn, server, tls_spec, env, &req).await
        }
    }
}

async fn send_h1_packet_conn(
    conn: &mut Option<H1PacketConn>,
    server: &Destination,
    tls_spec: &StreamSpec,
    env: &crate::outbound::DialEnv,
    req: &BuiltRequest,
) -> Result<(), String> {
    if conn.is_none() {
        let s = open_http_stream(server, tls_spec, env).await?;
        let (rh, wh) = tokio::io::split(s);
        *conn = Some(H1PacketConn {
            br: BufReader::new(rh),
            wh,
        });
    }
    let body_len = req.body.as_ref().map(|b| b.len()).unwrap_or(0);
    let head = build_h1_head(req, H1BodyMode::Length(body_len), false);
    let c = conn.as_mut().unwrap();
    if let Err(e) = c.wh.write_all(&head).await {
        *conn = None;
        return Err(format!("xhttp h1 packet head failed: {e}"));
    }
    if let Some(b) = &req.body {
        if let Err(e) = c.wh.write_all(b).await {
            *conn = None;
            return Err(format!("xhttp h1 packet body failed: {e}"));
        }
    }
    if let Err(e) = c.wh.flush().await {
        *conn = None;
        return Err(format!("xhttp h1 packet flush failed: {e}"));
    }
    let c = conn.as_mut().unwrap();
    let (status, resp_head, framing) = match read_h1_status(&mut c.br).await {
        Ok(v) => v,
        Err(e) => {
            *conn = None;
            return Err(e);
        }
    };
    let _ = read_body_all(&mut c.br, framing, 1024 * 1024).await;
    if resp_head
        .header("connection")
        .map(|v| v.to_ascii_lowercase().contains("close"))
        .unwrap_or(false)
    {
        *conn = None;
    }
    if status != 200 {
        *conn = None;
        return Err(format!("xhttp h1 packet returned status {status}"));
    }
    Ok(())
}

struct H1PacketConn {
    br: BufReader<tokio::io::ReadHalf<BoxedStream>>,
    wh: tokio::io::WriteHalf<BoxedStream>,
}

enum H2RecvState {
    Pending(Pin<Box<h2::client::ResponseFuture>>),
    Ready(h2::RecvStream),
}

struct H2TunnelStream {
    recv: Option<H2RecvState>,
    send: Option<h2::SendStream<Bytes>>,
    cur: Bytes,
    pos: usize,
    eof: bool,
    send_ended: bool,
}

impl H2TunnelStream {
    fn new(fut: h2::client::ResponseFuture, send: h2::SendStream<Bytes>) -> Self {
        Self {
            recv: Some(H2RecvState::Pending(Box::pin(fut))),
            send: Some(send),
            cur: Bytes::new(),
            pos: 0,
            eof: false,
            send_ended: false,
        }
    }
}

impl AsyncRead for H2TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.pos < self.cur.len() {
                let n = std::cmp::min(buf.remaining(), self.cur.len() - self.pos);
                if n == 0 {
                    return Poll::Ready(Ok(()));
                }
                buf.put_slice(&self.cur[self.pos..self.pos + n]);
                self.pos += n;
                if self.pos >= self.cur.len() {
                    self.cur = Bytes::new();
                    self.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            let mut resolved: Option<H2RecvState> = None;
            let poll = match self.recv.as_mut() {
                Some(H2RecvState::Pending(fut)) => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            format!("xhttp h2 response error: {e}"),
                        )))
                    }
                    Poll::Ready(Ok(resp)) => {
                        if resp.status() != http::StatusCode::OK {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::Other,
                                format!("xhttp h2 returned status {}", resp.status()),
                            )));
                        }
                        resolved = Some(H2RecvState::Ready(resp.into_body()));
                        None
                    }
                },
                Some(H2RecvState::Ready(recv)) => Some(recv.poll_data(cx)),
                None => {
                    self.eof = true;
                    continue;
                }
            };
            if let Some(state) = resolved {
                self.recv = Some(state);
                continue;
            }
            match poll {
                None => {
                    self.eof = true;
                }
                Some(Poll::Pending) => return Poll::Pending,
                Some(Poll::Ready(Some(Ok(chunk)))) => {
                    if let Some(H2RecvState::Ready(recv)) = self.recv.as_mut() {
                        let _ = recv.flow_control().release_capacity(chunk.len());
                    }
                    self.cur = chunk;
                    self.pos = 0;
                }
                Some(Poll::Ready(Some(Err(e)))) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        e.to_string(),
                    )))
                }
                Some(Poll::Ready(None)) => {
                    self.eof = true;
                }
            }
        }
    }
}

impl AsyncWrite for H2TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.send_ended {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "xhttp h2 send ended",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let send = match self.send.as_mut() {
            Some(send) => send,
            None => {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "xhttp h2 send missing",
                )))
            }
        };
        send.reserve_capacity(buf.len());
        let mut cap = send.capacity();
        if cap == 0 {
            match send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "xhttp h2 send ended",
                    )))
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        e.to_string(),
                    )))
                }
                Poll::Ready(Some(Ok(_))) => cap = send.capacity(),
            }
        }
        let take = buf.len().min(cap);
        if take == 0 {
            return Poll::Pending;
        }
        match send.send_data(Bytes::copy_from_slice(&buf[..take]), false) {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(e) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                e.to_string(),
            ))),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if !self.send_ended {
            self.send_ended = true;
            if let Some(send) = self.send.as_mut() {
                let _ = send.send_data(Bytes::new(), true);
            }
        }
        Poll::Ready(Ok(()))
    }
}

struct H2SendWriter {
    send: Option<h2::SendStream<Bytes>>,
    ended: bool,
}

impl H2SendWriter {
    fn new(send: h2::SendStream<Bytes>) -> Self {
        Self {
            send: Some(send),
            ended: false,
        }
    }
}

impl AsyncWrite for H2SendWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.ended {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "xhttp h2 send ended",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let send = match self.send.as_mut() {
            Some(send) => send,
            None => {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "xhttp h2 send missing",
                )))
            }
        };
        send.reserve_capacity(buf.len());
        let mut cap = send.capacity();
        if cap == 0 {
            match send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "xhttp h2 send ended",
                    )))
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        e.to_string(),
                    )))
                }
                Poll::Ready(Some(Ok(_))) => cap = send.capacity(),
            }
        }
        let take = buf.len().min(cap);
        if take == 0 {
            return Poll::Pending;
        }
        match send.send_data(Bytes::copy_from_slice(&buf[..take]), false) {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(e) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                e.to_string(),
            ))),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if !self.ended {
            self.ended = true;
            if let Some(send) = self.send.as_mut() {
                let _ = send.send_data(Bytes::new(), true);
            }
        }
        Poll::Ready(Ok(()))
    }
}

struct XmuxGuard {
    running: Arc<AtomicI32>,
}

impl XmuxGuard {
    fn new(running: Arc<AtomicI32>) -> Self {
        running.fetch_add(1, Ordering::Relaxed);
        Self { running }
    }
}

impl Drop for XmuxGuard {
    fn drop(&mut self) {
        self.running.fetch_sub(1, Ordering::Relaxed);
    }
}

struct GuardedStream {
    inner: BoxedStream,
    _guards: Vec<Arc<XmuxGuard>>,
}

impl AsyncRead for GuardedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for GuardedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

struct XmuxClient {
    send: h2::client::SendRequest<Bytes>,
    closed: Arc<AtomicBool>,
    running: Arc<AtomicI32>,
    left_usage: i32,
    left_requests: i32,
    reusable_until: Option<Instant>,
}

struct XmuxManager {
    concurrency: i32,
    connections: i32,
    c_max_reuse_times: crate::transport::XmuxRange,
    h_max_request_times: crate::transport::XmuxRange,
    h_max_reusable_secs: crate::transport::XmuxRange,
    clients: Vec<XmuxClient>,
}

impl XmuxManager {
    fn new(cfg: &crate::transport::XmuxSettings) -> Self {
        Self {
            concurrency: cfg.max_concurrency.pick(),
            connections: cfg.max_connections.pick(),
            c_max_reuse_times: cfg.c_max_reuse_times.clone(),
            h_max_request_times: cfg.h_max_request_times.clone(),
            h_max_reusable_secs: cfg.h_max_reusable_secs.clone(),
            clients: Vec::new(),
        }
    }

    async fn new_client(
        &self,
        server: &Destination,
        spec: &StreamSpec,
        env: &crate::outbound::DialEnv,
    ) -> Result<XmuxClient, String> {
        let http2 = http_version_is_h2(spec)?;
        let tls_spec = adjusted_http_spec(spec, http2);
        let (send, conn) = tokio::time::timeout(Duration::from_secs(15), async {
            let stream = open_http_stream(server, &tls_spec, env).await?;
            h2::client::handshake(stream)
                .await
                .map_err(|e| format!("xhttp h2 client handshake failed: {e}"))
        })
        .await
        .map_err(|_| "xhttp h2 client handshake timeout".to_string())??;
        let closed = Arc::new(AtomicBool::new(false));
        let closed2 = closed.clone();
        tokio::spawn(async move {
            let _ = conn.await;
            closed2.store(true, Ordering::Relaxed);
        });
        let reuse = self.c_max_reuse_times.pick();
        let left_usage = if reuse > 0 { reuse - 1 } else { -1 };
        let req_times = self.h_max_request_times.pick();
        let left_requests = if req_times > 0 { req_times } else { i32::MAX };
        let reuse_secs = self.h_max_reusable_secs.pick();
        let reusable_until = if reuse_secs > 0 {
            Some(Instant::now() + Duration::from_secs(reuse_secs as u64))
        } else {
            None
        };
        Ok(XmuxClient {
            send,
            closed,
            running: Arc::new(AtomicI32::new(0)),
            left_usage,
            left_requests,
            reusable_until,
        })
    }

    fn prune(&mut self) {
        let now = Instant::now();
        self.clients.retain(|c| {
            !c.closed.load(Ordering::Relaxed)
                && c.left_usage != 0
                && c.left_requests > 0
                && c.reusable_until.map(|t| now < t).unwrap_or(true)
        });
    }

    async fn select(
        &mut self,
        server: &Destination,
        spec: &StreamSpec,
        env: &crate::outbound::DialEnv,
    ) -> Result<(XmuxClientHandle, Arc<XmuxGuard>), String> {
        self.prune();
        let need_new = self.clients.is_empty()
            || (self.connections > 0 && self.clients.len() < self.connections as usize);
        if need_new {
            let c = self.new_client(server, spec, env).await?;
            let idx = self.clients.len();
            let running = c.running.clone();
            let send = c.send.clone();
            self.clients.push(c);
            self.clients[idx].left_requests = self.clients[idx].left_requests.saturating_sub(1);
            return Ok((XmuxClientHandle { send }, Arc::new(XmuxGuard::new(running))));
        }
        let mut eligible: Vec<usize> = (0..self.clients.len()).collect();
        if self.concurrency > 0 {
            eligible.retain(|&i| self.clients[i].running.load(Ordering::Relaxed) < self.concurrency);
        }
        let idx = if eligible.is_empty() {
            let c = self.new_client(server, spec, env).await?;
            let idx = self.clients.len();
            let running = c.running.clone();
            let send = c.send.clone();
            self.clients.push(c);
            self.clients[idx].left_requests = self.clients[idx].left_requests.saturating_sub(1);
            return Ok((XmuxClientHandle { send }, Arc::new(XmuxGuard::new(running))));
        } else {
            let pick = rand_range(0, eligible.len() - 1);
            eligible[pick]
        };
        let running = self.clients[idx].running.clone();
        let send = self.clients[idx].send.clone();
        self.clients[idx].left_requests = self.clients[idx].left_requests.saturating_sub(1);
        if self.clients[idx].left_usage > 0 {
            self.clients[idx].left_usage -= 1;
        }
        Ok((XmuxClientHandle { send }, Arc::new(XmuxGuard::new(running))))
    }
}

struct H1XmuxClient {
    slot: Arc<TokioMutex<Option<H1PacketConn>>>,
    running: Arc<AtomicI32>,
    left_usage: i32,
    left_requests: i32,
    reusable_until: Option<Instant>,
}

struct H1XmuxManager {
    concurrency: i32,
    connections: i32,
    c_max_reuse_times: crate::transport::XmuxRange,
    h_max_request_times: crate::transport::XmuxRange,
    h_max_reusable_secs: crate::transport::XmuxRange,
    clients: Vec<H1XmuxClient>,
}

impl H1XmuxManager {
    fn new(cfg: &crate::transport::XmuxSettings) -> Self {
        Self {
            concurrency: cfg.max_concurrency.pick(),
            connections: cfg.max_connections.pick(),
            c_max_reuse_times: cfg.c_max_reuse_times.clone(),
            h_max_request_times: cfg.h_max_request_times.clone(),
            h_max_reusable_secs: cfg.h_max_reusable_secs.clone(),
            clients: Vec::new(),
        }
    }

    fn new_client(&self) -> H1XmuxClient {
        let reuse = self.c_max_reuse_times.pick();
        let left_usage = if reuse > 0 { reuse - 1 } else { -1 };
        let req_times = self.h_max_request_times.pick();
        let left_requests = if req_times > 0 { req_times } else { i32::MAX };
        let reuse_secs = self.h_max_reusable_secs.pick();
        let reusable_until = if reuse_secs > 0 {
            Some(Instant::now() + Duration::from_secs(reuse_secs as u64))
        } else {
            None
        };
        H1XmuxClient {
            slot: Arc::new(TokioMutex::new(None)),
            running: Arc::new(AtomicI32::new(0)),
            left_usage,
            left_requests,
            reusable_until,
        }
    }

    fn prune(&mut self) {
        let now = Instant::now();
        self.clients.retain(|c| {
            c.left_usage != 0
                && c.left_requests > 0
                && c.reusable_until.map(|t| now < t).unwrap_or(true)
        });
    }

    fn select(&mut self) -> (Arc<TokioMutex<Option<H1PacketConn>>>, Arc<XmuxGuard>) {
        self.prune();
        let need_new = self.clients.is_empty()
            || (self.connections > 0 && self.clients.len() < self.connections as usize);
        if need_new {
            let c = self.new_client();
            let idx = self.clients.len();
            let running = c.running.clone();
            let slot = c.slot.clone();
            self.clients.push(c);
            self.clients[idx].left_requests = self.clients[idx].left_requests.saturating_sub(1);
            return (slot, Arc::new(XmuxGuard::new(running)));
        }
        let mut eligible: Vec<usize> = (0..self.clients.len()).collect();
        if self.concurrency > 0 {
            eligible.retain(|&i| self.clients[i].running.load(Ordering::Relaxed) < self.concurrency);
        }
        let idx = if eligible.is_empty() {
            let c = self.new_client();
            let idx = self.clients.len();
            let running = c.running.clone();
            let slot = c.slot.clone();
            self.clients.push(c);
            self.clients[idx].left_requests = self.clients[idx].left_requests.saturating_sub(1);
            return (slot, Arc::new(XmuxGuard::new(running)));
        } else {
            let pick = rand_range(0, eligible.len() - 1);
            eligible[pick]
        };
        let running = self.clients[idx].running.clone();
        let slot = self.clients[idx].slot.clone();
        self.clients[idx].left_requests = self.clients[idx].left_requests.saturating_sub(1);
        if self.clients[idx].left_usage > 0 {
            self.clients[idx].left_usage -= 1;
        }
        (slot, Arc::new(XmuxGuard::new(running)))
    }
}

static H1_XMUX_MANAGERS: OnceLock<Mutex<HashMap<String, Arc<TokioMutex<H1XmuxManager>>>>> = OnceLock::new();

struct XmuxClientHandle {
    send: h2::client::SendRequest<Bytes>,
}

static XMUX_MANAGERS: OnceLock<Mutex<HashMap<String, Arc<TokioMutex<XmuxManager>>>>> = OnceLock::new();

fn dial_env_key(env: &crate::outbound::DialEnv) -> String {
    format!(
        "{:?}|{:?}|{:?}|{:?}",
        env.send_through, env.sockopt, env.dialer_proxy, env.resolver.is_some()
    )
}

fn xmux_manager_key(server: &Destination, spec: &StreamSpec, cfg: &XhttpSettings, env: &crate::outbound::DialEnv) -> String {
    format!(
        "{:?}|{:?}|{}|{:?}|{}|{:?}|{:?}|{}",
        server,
        spec.security,
        spec.network,
        spec.tls.as_ref().and_then(|t| t.server_name.clone()),
        spec.alpn_key(),
        cfg.host,
        cfg.xmux,
        dial_env_key(env)
    )
}

trait StreamSpecAlpnKey {
    fn alpn_key(&self) -> String;
}

impl StreamSpecAlpnKey for StreamSpec {
    fn alpn_key(&self) -> String {
        self.tls
            .as_ref()
            .map(|t| t.alpn.join(","))
            .unwrap_or_default()
    }
}

async fn make_backend(
    server: &Destination,
    spec: &StreamSpec,
    env: &crate::outbound::DialEnv,
    cfg: &XhttpSettings,
) -> Result<(ClientBackend, Option<Arc<XmuxGuard>>), String> {
    spec.validate_supported()?;
    let http2 = http_version_is_h2(spec)?;
    if http2 {
        let key = xmux_manager_key(server, spec, cfg, env);
        let map = XMUX_MANAGERS.get_or_init(|| Mutex::new(HashMap::new()));
        let manager = {
            let mut guard = map.lock().unwrap();
            guard
                .entry(key)
                .or_insert_with(|| Arc::new(TokioMutex::new(XmuxManager::new(&cfg.xmux))))
                .clone()
        };
        let mut mgr = manager.lock().await;
        let (handle, guard) = mgr.select(server, spec, env).await?;
        Ok((ClientBackend::H2 { send: handle.send }, Some(guard)))
    } else {
        let tls_spec = adjusted_http_spec(spec, false);
        let key = format!("h1|{}", xmux_manager_key(server, spec, cfg, env));
        let map = H1_XMUX_MANAGERS.get_or_init(|| Mutex::new(HashMap::new()));
        let manager = {
            let mut guard = map.lock().unwrap();
            guard
                .entry(key)
                .or_insert_with(|| Arc::new(TokioMutex::new(H1XmuxManager::new(&cfg.xmux))))
                .clone()
        };
        let mut mgr = manager.lock().await;
        let (slot, guard) = mgr.select();
        Ok((
            ClientBackend::H1 {
                server: server.clone(),
                tls_spec,
                env: env.clone(),
                slot: Some(slot),
            },
            Some(guard),
        ))
    }
}

fn generate_session_id(cfg: &XhttpSettings) -> String {
    let table = match cfg.session_id_table.as_str() {
        "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "HEX" => "0123456789ABCDEF",
        "alphabet" => "abcdefghijklmnopqrstuvwxyz",
        "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
        "hex" => "0123456789abcdef",
        "number" => "0123456789",
        other => other,
    };
    let mut a = cfg.session_id_length.0;
    let mut b = cfg.session_id_length.1;
    if a > b {
        std::mem::swap(&mut a, &mut b);
    }
    if !table.is_empty() && b > 0 {
        let len = rand_range(a.max(1) as usize, b as usize);
        let chars: Vec<char> = table.chars().collect();
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            out.push(chars[rand_range(0, chars.len() - 1)]);
        }
        return out;
    }
    uuid::Uuid::new_v4().to_string()
}

async fn connect_stream_one(
    backend: &ClientBackend,
    cfg: &XhttpSettings,
    spec: &StreamSpec,
    dest: &Address,
) -> Result<BoxedStream, String> {
    let method = cfg.uplink_method();
    let req = build_xhttp_request(cfg, spec, dest, &method, None, None, None, true);
    match backend {
        ClientBackend::H1 { server, tls_spec, env, .. } => {
            let s = open_http_stream(server, tls_spec, env).await?;
            let (rh, mut wh) = tokio::io::split(s);
            let head = build_h1_head(&req, H1BodyMode::Chunked, true);
            wh.write_all(&head)
                .await
                .map_err(|e| format!("xhttp stream-one head failed: {e}"))?;
            wh.flush()
                .await
                .map_err(|e| format!("xhttp stream-one flush failed: {e}"))?;
            crate::log_debug!("xhttp stream-one head sent");
            let (rtx, rrx) = mpsc::channel::<Vec<u8>>(32);
            tokio::spawn(async move {
                let mut br = BufReader::new(rh);
                let rtxw = UploadTx::Bounded(rtx);
                match read_h1_status(&mut br).await {
                    Ok((200, _, framing)) => {
                        let _ = forward_body(&mut br, framing, &rtxw).await;
                    }
                    Ok((status, _, _)) => {
                        crate::log_debug!("xhttp stream-one returned status {}", status);
                    }
                    Err(e) => crate::log_debug!("xhttp stream-one read failed: {}", e),
                }
            });
            let (wtx, mut wrx) = mpsc::channel::<Vec<u8>>(64);
            tokio::spawn(async move {
                let mut cw = ChunkedWriter::new(wh);
                while let Some(chunk) = wrx.recv().await {
                    crate::log_debug!("xhttp stream-one writer chunk {}", chunk.len());
                    if let Err(e) = cw.write_all(&chunk).await {
                        crate::log_debug!("xhttp stream-one write failed: {}", e);
                        break;
                    }
                    let _ = cw.flush().await;
                }
                crate::log_debug!("xhttp stream-one writer done");
                let _ = cw.shutdown().await;
            });
            Ok(Box::new(TunnelStream {
                rd: Box::new(ChannelReader::new(rrx)),
                wr: Box::new(ChannelWriter::new(wtx)),
            }))
        }
        ClientBackend::H2 { send } => {
            let http_req = build_h2_request(&req)?;
            let mut sender = send.clone();
            let (fut, s) = sender
                .send_request(http_req, false)
                .map_err(|e| format!("xhttp h2 stream-one failed: {e}"))?;
            Ok(Box::new(H2TunnelStream::new(fut, s)))
        }
    }
}

async fn connect_stream_up(
    backend: &ClientBackend,
    cfg: &XhttpSettings,
    spec: &StreamSpec,
    dest: &Address,
    session_id: &str,
    down_source: Option<(&ClientBackend, &XhttpSettings, &StreamSpec, &Destination)>,
) -> Result<BoxedStream, String> {
    let down = if let Some((db, dc, ds, dd)) = down_source {
        open_h1_or_h2_get(db, dc, ds, &dd.address, session_id).await?
    } else {
        open_h1_or_h2_get(backend, cfg, spec, dest, session_id).await?
    };
    let method = cfg.uplink_method();
    let req = build_xhttp_request(cfg, spec, dest, &method, Some(session_id), None, None, true);
    let wr: BoxedWrite = match backend {
        ClientBackend::H1 { server, tls_spec, env, .. } => {
            let s = open_http_stream(server, tls_spec, env).await?;
            let (_rh, mut wh) = tokio::io::split(s);
            let head = build_h1_head(&req, H1BodyMode::Chunked, true);
            wh.write_all(&head)
                .await
                .map_err(|e| format!("xhttp stream-up head failed: {e}"))?;
            wh.flush()
                .await
                .map_err(|e| format!("xhttp stream-up flush failed: {e}"))?;
            Box::new(ChunkedWriter::new(wh))
        }
        ClientBackend::H2 { send } => {
            let http_req = build_h2_request(&req)?;
            let mut sender = send.clone();
            let (fut, s) = sender
                .send_request(http_req, false)
                .map_err(|e| format!("xhttp h2 stream-up failed: {e}"))?;
            tokio::spawn(async move {
                if let Ok(resp) = fut.await {
                    let mut recv = resp.into_body();
                    while let Some(res) = std::future::poll_fn(|cx| recv.poll_data(cx)).await {
                        match res {
                            Ok(chunk) => {
                                let _ = recv.flow_control().release_capacity(chunk.len());
                            }
                            Err(_) => break,
                        }
                    }
                }
            });
            Box::new(H2SendWriter::new(s))
        }
    };
    Ok(Box::new(TunnelStream { rd: down, wr }))
}

async fn open_h1_or_h2_get(
    backend: &ClientBackend,
    cfg: &XhttpSettings,
    spec: &StreamSpec,
    dest: &Address,
    session_id: &str,
) -> Result<BoxedRead, String> {
    open_h1_get_reader(backend, cfg, spec, dest, session_id).await
}

async fn connect_packet_up(
    backend: &ClientBackend,
    cfg: &XhttpSettings,
    spec: &StreamSpec,
    dest: &Address,
    session_id: &str,
    down: BoxedRead,
) -> Result<BoxedStream, String> {
    let (wtx, mut wrx) = mpsc::channel::<Vec<u8>>(64);
    let backend2 = backend.clone();
    let cfg2 = cfg.clone();
    let spec2 = spec.clone();
    let dest2 = dest.clone();
    let sid2 = session_id.to_string();
    tokio::spawn(async move {
        let mut seq: u64 = 0;
        let mut conn: Option<H1PacketConn> = None;
        let max_chunk = cfg2.max_post_bytes().max(1);
        while let Some(data) = wrx.recv().await {
            for chunk in data.chunks(max_chunk) {
                let mut attempt = 0u32;
                loop {
                    match send_h1_packet(
                        &mut conn,
                        &backend2,
                        &cfg2,
                        &spec2,
                        &dest2,
                        &sid2,
                        seq,
                        chunk,
                    )
                    .await
                    {
                        Ok(()) => break,
                        Err(e) => {
                            attempt += 1;
                            if attempt >= 8 {
                                crate::log_debug!("xhttp packet upload failed: {}", e);
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis((20 * (1u64 << attempt.min(4))).min(300))).await;
                        }
                    }
                }
                seq += 1;
            }
        }
    });
    Ok(Box::new(TunnelStream {
        rd: down,
        wr: Box::new(ChannelWriter::new(wtx)),
    }))
}

struct DownloadSide {
    backend: ClientBackend,
    cfg: XhttpSettings,
    spec: StreamSpec,
    dest: Destination,
    guard: Option<Arc<XmuxGuard>>,
}

async fn build_download_side(
    server: &Destination,
    env: &crate::outbound::DialEnv,
    parent_cfg: &XhttpSettings,
) -> Result<Option<DownloadSide>, String> {
    let Some(ds) = parent_cfg.download_settings.as_ref() else {
        return Ok(None);
    };
    let spec2 = (*ds.stream).clone();
    spec2.validate_supported()?;
    let mut cfg2 = if spec2.network == "splithttp" {
        spec2.xhttp.clone().unwrap_or_else(|| parent_cfg.clone())
    } else if let Some(c) = spec2.xhttp.as_ref() {
        c.clone()
    } else {
        parent_cfg.clone()
    };
    cfg2.download_settings = None;
    let mut dest2 = if let Some(addr) = &ds.address {
        let default_port = if spec2.security == "tls" { 443 } else { 80 };
        Destination::parse_host_port(addr, default_port)?
    } else {
        server.clone()
    };
    if let Some(port) = ds.port {
        dest2.port = port;
    }
    let (backend, guard) = make_backend(&dest2, &spec2, env, &cfg2).await?;
    Ok(Some(DownloadSide {
        backend,
        cfg: cfg2,
        spec: spec2,
        dest: dest2,
        guard,
    }))
}

pub async fn connect_client(
    server: &Destination,
    spec: &StreamSpec,
    env: &crate::outbound::DialEnv,
) -> Result<BoxedStream, String> {
    spec.validate_supported()?;
    let cfg = spec.xhttp.clone().unwrap_or_default();
    let (backend, guard1) = make_backend(server, spec, env, &cfg).await?;
    let download = build_download_side(server, env, &cfg).await?;
    let mut guards: Vec<Arc<XmuxGuard>> = Vec::new();
    if let Some(g) = guard1 {
        guards.push(g);
    }
    if let Some(g) = download.as_ref().and_then(|d| d.guard.clone()) {
        guards.push(g);
    }
    let mode = cfg.effective_mode().to_string();
    let mode = if mode == "auto" {
        if spec.security == "reality" {
            if download.is_some() {
                "stream-up".to_string()
            } else {
                "stream-one".to_string()
            }
        } else {
            "packet-up".to_string()
        }
    } else {
        mode
    };
    if mode == "stream-one" && download.is_some() {
        return Err("Can not use downloadSettings in stream-one mode.".to_string());
    }
    let stream = match mode.as_str() {
        "stream-one" => connect_stream_one(&backend, &cfg, spec, &server.address).await?,
        "stream-up" => {
            let sid = generate_session_id(&cfg);
            let down_src = download.as_ref().map(|d| (&d.backend, &d.cfg, &d.spec, &d.dest));
            connect_stream_up(&backend, &cfg, spec, &server.address, &sid, down_src).await?
        }
        "packet-up" => {
            let sid = generate_session_id(&cfg);
            let down = if let Some(d) = download.as_ref() {
                open_h1_or_h2_get(&d.backend, &d.cfg, &d.spec, &d.dest.address, &sid).await?
            } else {
                open_h1_or_h2_get(&backend, &cfg, spec, &server.address, &sid).await?
            };
            connect_packet_up(&backend, &cfg, spec, &server.address, &sid, down).await?
        }
        other => return Err(format!("unsupported xhttp mode '{other}'")),
    };
    if guards.is_empty() {
        Ok(stream)
    } else {
        Ok(Box::new(GuardedStream {
            inner: stream,
            _guards: guards,
        }))
    }
}

#[cfg(test)]
mod xhttp_fix_tests {
    use super::*;

    #[test]
    fn hpack_huffman_table_and_tokenish_work() {
        assert_eq!(huffman_bits_len(b"www.example.com"), 12);
        assert_eq!(HP_BITS[b'X' as usize], 8);
        assert_eq!(HP_BITS[b'Z' as usize], 8);
        for target in [20usize, 100, 500, 1000] {
            let s = generate_tokenish_padding(target);
            let l = huffman_bits_len(s.as_bytes()) as isize;
            assert!((l - target as isize).abs() <= 2, "target={target} got={l}");
        }
        let mut xs = XhttpSettings::default();
        xs.x_padding_bytes = (100, 200);
        xs.x_padding_method = "tokenish".to_string();
        xs.finalize();
        let good = generate_tokenish_padding(150);
        assert!(padding_valid(&xs, Some(&good)));
        assert!(!padding_valid(&xs, Some(&"X".repeat(50))));
        assert!(!padding_valid(&xs, Some("")));
    }

    #[test]
    fn body_framing_rejects_smuggling() {
        let mk = |hs: Vec<(&str, &str)>| H1RequestHead {
            method: "POST".to_string(),
            target: "/".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: hs.into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        };
        assert!(body_framing(&mk(vec![("Content-Length", "5"), ("Transfer-Encoding", "chunked")])).is_err());
        assert!(body_framing(&mk(vec![("Content-Length", "5"), ("Content-Length", "7")])).is_err());
        assert!(body_framing(&mk(vec![("Content-Length", "abc")])).is_err());
        assert!(matches!(body_framing(&mk(vec![("Content-Length", "5")])).unwrap(), BodyFraming::Length(5)));
    }
}
