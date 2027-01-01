use crate::net::{Address, Destination};
use crate::proto::shadowsocks::ShadowsocksClientConfig;
use crate::proto::trojan::TrojanClientConfig;
use crate::proto::vless::VlessClientConfig;
use crate::proto::vmess::VmessClientConfig;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use ipnet::IpNet;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any;
    fn as_any(&self) -> &dyn std::any::Any;
}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncStream for T {
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

pub type BoxedStream = Box<dyn AsyncStream>;

pub struct ConnectionCancel {
    cancelled: AtomicBool,
    tx: tokio::sync::watch::Sender<bool>,
    pub(crate) notify: Arc<tokio::sync::Notify>,
}

impl ConnectionCancel {
    pub fn new() -> Arc<Self> {
        let (tx, _) = tokio::sync::watch::channel(false);
        Arc::new(Self {
            cancelled: AtomicBool::new(false),
            tx,
            notify: Arc::new(tokio::sync::Notify::new()),
        })
    }

    pub fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::SeqCst) {
            self.tx.send_replace(true);
            self.notify.notify_waiters();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let mut rx = self.tx.subscribe();
        let _ = rx.wait_for(|v| *v).await;
    }
}

pub struct CancelableStream {
    inner: BoxedStream,
    cancel: Arc<ConnectionCancel>,
    waiter: Option<Pin<Box<tokio::sync::futures::OwnedNotified>>>,
}

impl CancelableStream {
    pub fn new(inner: BoxedStream, cancel: Arc<ConnectionCancel>) -> Self {
        Self {
            inner,
            cancel,
            waiter: None,
        }
    }

    pub(crate) fn inner(&self) -> &BoxedStream {
        &self.inner
    }
}

pub(crate) fn unwrap_tcp_stream(stream: &BoxedStream) -> Option<&tokio::net::TcpStream> {
    let mut current: &dyn AsyncStream = &**stream;
    loop {
        let any = current.as_any();
        if let Some(tcp) = any.downcast_ref::<tokio::net::TcpStream>() {
            return Some(tcp);
        }
        if let Some(cancelable) = any.downcast_ref::<CancelableStream>() {
            current = &*cancelable.inner;
            continue;
        }
        return None;
    }
}

impl AsyncRead for CancelableStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.cancel.is_cancelled() {
            return Poll::Ready(Ok(()));
        }
        if this.waiter.is_none() {
            let notify = this.cancel.notify.clone();
            this.waiter = Some(Box::pin(notify.notified_owned()));
        }
        if let Some(waiter) = this.waiter.as_mut() {
            if waiter.as_mut().poll(cx).is_ready() {
                this.waiter = None;
                if this.cancel.is_cancelled() {
                    return Poll::Ready(Ok(()));
                }
            }
        }
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Pending => {
                if this.cancel.is_cancelled() {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            }
            other => other,
        }
    }
}

impl AsyncWrite for CancelableStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.cancel.is_cancelled() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection closed",
            )));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(target_os = "linux")]
pub fn tune_tcp_socket(stream: &tokio::net::TcpStream) {
    use std::os::fd::AsRawFd;
    let one: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_QUICKACK,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    let _ = rc;
}

#[cfg(not(target_os = "linux"))]
pub fn tune_tcp_socket(_stream: &tokio::net::TcpStream) {}

pub use crate::transport::StreamSpec;

#[derive(Clone, Debug)]
pub struct SocksClientConfig {
    pub server: Destination,
    pub username: String,
    pub password: String,
}

#[derive(Clone, Debug)]
pub struct HttpClientConfig {
    pub server: Destination,
    pub username: String,
    pub password: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreedomRuleAction {
    Allow,
    Block,
}

#[derive(Clone, Debug)]
pub struct FreedomFinalRule {
    pub action: FreedomRuleAction,
    pub networks: Option<Vec<String>>,
    pub ports: Option<Vec<(u16, u16)>>,
    pub ips: Option<Vec<IpNet>>,
    pub block_delay_min: u64,
    pub block_delay_max: u64,
}

impl FreedomFinalRule {
    pub fn matches(&self, network: &str, ip: Option<IpAddr>, port: u16) -> bool {
        if let Some(networks) = &self.networks {
            if !networks.iter().any(|n| n.eq_ignore_ascii_case(network)) {
                return false;
            }
        }
        if let Some(ports) = &self.ports {
            if !ports.iter().any(|(from, to)| port >= *from && port <= *to) {
                return false;
            }
        }
        if let Some(ips) = &self.ips {
            let Some(ip) = ip else {
                return false;
            };
            if !ips.iter().any(|net| net.contains(&ip)) {
                return false;
            }
        }
        true
    }

    pub fn block_delay_secs(&self) -> u64 {
        let (mut min, mut max) = (self.block_delay_min, self.block_delay_max);
        if max < min {
            std::mem::swap(&mut min, &mut max);
        }
        if max == min {
            min
        } else {
            rand::Rng::gen_range(&mut rand::thread_rng(), min..=max)
        }
    }
}

#[derive(Clone, Debug)]
pub struct FreedomConfig {
    pub domain_strategy: String,
    pub redirect: Option<String>,
    pub final_rules: Vec<FreedomFinalRule>,
}

impl Default for FreedomConfig {
    fn default() -> Self {
        Self {
            domain_strategy: "AsIs".to_string(),
            redirect: None,
            final_rules: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DnsOutboundRule {
    pub action: String,
    pub qtypes: Option<Vec<u16>>,
    pub domains: Vec<crate::router::DomainRule>,
    pub rcode: u8,
}

#[derive(Clone, Debug, Default)]
pub struct DnsOutboundConfig {
    pub rewrite_network: String,
    pub rewrite_address: Option<String>,
    pub rewrite_port: u16,
    pub rules: Vec<DnsOutboundRule>,
}

#[derive(Clone, Debug)]
pub enum OutboundProtocol {
    Freedom(FreedomConfig),
    Blackhole,
    Socks(SocksClientConfig),
    Http(HttpClientConfig),
    Vless(VlessClientConfig),
    Trojan(TrojanClientConfig),
    Shadowsocks(ShadowsocksClientConfig),
    Vmess(VmessClientConfig),
    Dns(DnsOutboundConfig),
    Loopback(LoopbackConfig),
}

#[derive(Clone, Debug, Default)]
pub struct LoopbackConfig {
    pub inbound_tag: String,
    pub sniffing: crate::sniff::SniffingConfig,
}

#[derive(Clone, Debug)]
pub struct MuxConfig {
    pub enabled: bool,
    pub concurrency: i32,
    pub xudp_concurrency: i32,
    pub xudp_proxy_udp443: String,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            concurrency: 0,
            xudp_concurrency: 0,
            xudp_proxy_udp443: "reject".to_string(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct OutboundSpec {
    pub tag: String,
    pub protocol: OutboundProtocol,
    pub stream: StreamSpec,
    pub send_through: Option<String>,
    pub target_strategy: Option<String>,
    pub dialer_proxy: Option<String>,
    pub mux: Option<MuxConfig>,
    pub resolver: Option<std::sync::Arc<crate::dns::DnsResolver>>,
}

#[derive(Clone, Debug)]
pub struct DialContext {
    pub inbound_tag: String,
    pub user: Option<String>,
}

impl OutboundSpec {
    pub fn protocol_name(&self) -> &'static str {
        match &self.protocol {
            OutboundProtocol::Freedom(_) => "freedom",
            OutboundProtocol::Blackhole => "blackhole",
            OutboundProtocol::Socks(_) => "socks",
            OutboundProtocol::Http(_) => "http",
            OutboundProtocol::Vless(_) => "vless",
            OutboundProtocol::Trojan(_) => "trojan",
            OutboundProtocol::Shadowsocks(_) => "shadowsocks",
            OutboundProtocol::Vmess(_) => "vmess",
            OutboundProtocol::Dns(_) => "dns",
            OutboundProtocol::Loopback(_) => "loopback",
        }
    }
}

pub struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxedStream,
}

impl PrefixedStream {
    pub fn new(prefix: Vec<u8>, inner: BoxedStream) -> Self {
        Self { prefix, pos: 0, inner }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = std::cmp::min(buf.remaining(), self.prefix.len() - self.pos);
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct LimitUploadStream {
    remaining: Option<u64>,
    inner: BoxedStream,
}

impl LimitUploadStream {
    pub fn new(inner: BoxedStream, remaining: Option<u64>) -> Self {
        Self { remaining, inner }
    }
}

impl AsyncRead for LimitUploadStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let max = match self.remaining {
            Some(rem) => {
                if rem == 0 {
                    return std::task::Poll::Ready(Ok(()));
                }
                buf.remaining().min(rem.min(65536) as usize)
            }
            None => buf.remaining(),
        };
        if max == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        let slice = buf.initialize_unfilled_to(max);
        let mut sub = ReadBuf::new(slice);
        match std::pin::Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
            std::task::Poll::Ready(Ok(())) => {
                let n = sub.filled().len();
                buf.advance(n);
                if let Some(rem) = self.remaining.as_mut() {
                    *rem = rem.saturating_sub(n as u64);
                }
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for LimitUploadStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub fn parse_target_address(v: &str) -> Address {
    Address::parse(v)
}
