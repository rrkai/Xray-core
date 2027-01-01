use crate::net::{Address, Destination};
use crate::proxy::{
    BoxedStream, DnsOutboundConfig, FreedomConfig, FreedomRuleAction, HttpClientConfig,
    OutboundProtocol, OutboundSpec, SocksClientConfig, StreamSpec,
};
use crate::transport::SockoptSettings;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpSocket;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use ipnet::IpNet;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub enum FreedomVerdict {
    Allow(Destination),
    Block(u64),
}

pub struct BlackholeStream {
    timer: Pin<Box<tokio::time::Sleep>>,
}

impl BlackholeStream {
    pub fn new(delay: Duration) -> Self {
        Self {
            timer: Box::pin(tokio::time::sleep(delay)),
        }
    }
}

impl Unpin for BlackholeStream {}

impl AsyncRead for BlackholeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.timer.as_mut().poll(cx).is_ready() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

impl AsyncWrite for BlackholeStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn default_private_nets() -> &'static Vec<IpNet> {
    static NETS: OnceLock<Vec<IpNet>> = OnceLock::new();
    NETS.get_or_init(|| {
        [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "192.88.99.0/24",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/3",
            "::/127",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
        ]
        .iter()
        .filter_map(|s| s.parse::<IpNet>().ok())
        .collect()
    })
}

pub fn private_ip_nets() -> &'static Vec<IpNet> {
    default_private_nets()
}

pub fn is_private_blocked_ip(ip: IpAddr) -> bool {
    default_private_nets().iter().any(|net| net.contains(&ip))
}

fn freedom_default_private(inbound_protocol: Option<&str>) -> bool {
    match inbound_protocol {
        Some(p) => matches!(p, "vless" | "vmess" | "trojan" | "hysteria" | "wireguard")
            || p.starts_with("shadowsocks"),
        None => false,
    }
}

fn skip_resolve_for_allow_all(cfg: &FreedomConfig, network: &str) -> bool {
    if let Some(first) = cfg.final_rules.first() {
        if first.action == FreedomRuleAction::Allow
            && first.ports.is_none()
            && first.ips.is_none()
            && first
                .networks
                .as_ref()
                .map(|ns| ns.iter().any(|n| n.eq_ignore_ascii_case(network)))
                .unwrap_or(true)
        {
            return true;
        }
    }
    false
}

async fn resolve_domain_ips(
    domain: &str,
    port: u16,
    strategy: &str,
    resolver: Option<&crate::dns::DnsResolver>,
) -> Result<Vec<IpAddr>, String> {
    let ips: Vec<IpAddr> = if let Some(resolver) = resolver {
        resolver.resolve(domain, port, Some(strategy)).await?
    } else {
        tokio::net::lookup_host((domain, port))
            .await
            .map_err(|e| format!("failed to resolve {domain}: {e}"))?
            .map(|a| a.ip())
            .collect()
    };
    if ips.is_empty() {
        return Err(format!("no address for {domain}"));
    }
    let strategy = strategy.to_ascii_lowercase();
    let prefer_v6 = match strategy.as_str() {
        "useipv6" | "forceipv6" | "useipv6v4" | "forceipv6v4" => Some(true),
        "useipv4" | "forceipv4" | "useipv4v6" | "forceipv4v6" => Some(false),
        _ => None,
    };
    let mut ips = ips;
    if let Some(v6) = prefer_v6 {
        ips.sort_by_key(|ip| ip.is_ipv6() != v6);
    }
    Ok(ips)
}

pub async fn evaluate_freedom(
    cfg: &FreedomConfig,
    target: &Destination,
    inbound_protocol: Option<&str>,
    network: &str,
    resolver: Option<&crate::dns::DnsResolver>,
) -> Result<FreedomVerdict, String> {
    let mut dest = target.clone();
    if let Some(r) = &cfg.redirect {
        if !r.is_empty() {
            dest = parse_redirect(r, target)?;
        }
    }
    let default_private = freedom_default_private(inbound_protocol);
    let has_rules = !cfg.final_rules.is_empty() || default_private;
    if let Address::Domain(domain) = &dest.address {
        if has_rules && !skip_resolve_for_allow_all(cfg, network) {
            let ips = resolve_domain_ips(domain, dest.port, &cfg.domain_strategy, resolver).await?;
            dest.address = Address::Ip(ips[0]);
        }
    }
    let ip = match &dest.address {
        Address::Ip(ip) => Some(*ip),
        Address::Domain(_) => None,
    };
    if let Some(rule) = cfg
        .final_rules
        .iter()
        .find(|r| r.matches(network, ip, dest.port))
    {
        return match rule.action {
            FreedomRuleAction::Allow => Ok(FreedomVerdict::Allow(dest)),
            FreedomRuleAction::Block => Ok(FreedomVerdict::Block(rule.block_delay_secs())),
        };
    }
    if default_private {
        if let Some(ip) = ip {
            if is_private_blocked_ip(ip) {
                return Ok(FreedomVerdict::Block(
                    rand::Rng::gen_range(&mut rand::thread_rng(), 30u64..=90u64),
                ));
            }
        }
    }
    Ok(FreedomVerdict::Allow(dest))
}

struct PrePoolState {
    conns: std::collections::VecDeque<(Instant, BoxedStream)>,
    inflight: usize,
}

static PRE_POOLS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<std::sync::Mutex<PrePoolState>>>>,
> = std::sync::OnceLock::new();

fn preconnect_key(server: &Destination, stream: &StreamSpec) -> String {
    format!("{:?}|{:?}", server, stream)
}

#[derive(Clone)]
pub(crate) struct DialEnv {
    pub resolver: Option<Arc<crate::dns::DnsResolver>>,
    pub app: Option<Arc<crate::app::App>>,
    pub dialer_proxy: Option<String>,
    pub send_through: Option<String>,
    pub sockopt: Option<SockoptSettings>,
    pub depth: u8,
    pub inbound_protocol: Option<String>,
    pub orig_ctx: Option<crate::router::RouteContext>,
}

impl DialEnv {
    pub(crate) fn from_outbound(
        outbound: &OutboundSpec,
        app: Option<&Arc<crate::app::App>>,
        depth: u8,
    ) -> Self {
        let dialer_proxy = outbound
            .dialer_proxy
            .clone()
            .or_else(|| outbound.stream.sockopt.as_ref().and_then(|s| s.dialer_proxy.clone()));
        Self {
            resolver: outbound.resolver.clone(),
            app: app.cloned(),
            dialer_proxy,
            send_through: outbound.send_through.clone(),
            sockopt: outbound.stream.sockopt.clone(),
            depth,
            inbound_protocol: None,
            orig_ctx: None,
        }
    }
}

fn take_prewarmed(
    server: &Destination,
    stream: &StreamSpec,
    testpre: u32,
    env: DialEnv,
) -> Option<BoxedStream> {
    let key = preconnect_key(server, stream);
    let map = PRE_POOLS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let pool = {
        let mut pools = map.lock().unwrap();
        pools
            .entry(key)
            .or_insert_with(|| {
                Arc::new(std::sync::Mutex::new(PrePoolState {
                    conns: std::collections::VecDeque::new(),
                    inflight: 0,
                }))
            })
            .clone()
    };
    let target_len = testpre.max(1) as usize;
    let mut state = pool.lock().unwrap();
    let now = Instant::now();
    let mut conn = None;
    while let Some((exp, c)) = state.conns.pop_front() {
        if exp > now {
            conn = Some(c);
            break;
        }
    }
    let need = target_len.saturating_sub(state.conns.len() + state.inflight);
    state.inflight += need;
    drop(state);
    if need > 0 {
        let server_clone = server.clone();
        let stream_clone = stream.clone();
        let pool_clone = pool.clone();
        let env_clone = env.clone();
        tokio::spawn(async move {
            for _ in 0..need {
                match connect_server(&server_clone, &stream_clone, &env_clone).await {
                    Ok(c) => {
                        let mut st = pool_clone.lock().unwrap();
                        if st.conns.len() < target_len {
                            st.conns.push_back((
                                Instant::now() + Duration::from_secs(120),
                                c,
                            ));
                        }
                        st.inflight = st.inflight.saturating_sub(1);
                    }
                    Err(_) => {
                        let mut st = pool_clone.lock().unwrap();
                        st.inflight = st.inflight.saturating_sub(1);
                    }
                }
            }
        });
    }
    conn
}

pub async fn dial(
    outbound: &OutboundSpec,
    target: &Destination,
    inbound_protocol: Option<&str>,
    app: Option<&Arc<crate::app::App>>,
) -> Result<BoxedStream, String> {
    dial_with_ctx(outbound, target, inbound_protocol, app, None).await
}

pub async fn dial_with_ctx(
    outbound: &OutboundSpec,
    target: &Destination,
    inbound_protocol: Option<&str>,
    app: Option<&Arc<crate::app::App>>,
    route_ctx: Option<&crate::router::RouteContext>,
) -> Result<BoxedStream, String> {
    let mut env = DialEnv::from_outbound(outbound, app, 0);
    env.orig_ctx = route_ctx.cloned();
    dial_core(outbound, target, inbound_protocol, &env).await
}

pub(crate) async fn dial_core(
    outbound: &OutboundSpec,
    target: &Destination,
    inbound_protocol: Option<&str>,
    env: &DialEnv,
) -> Result<BoxedStream, String> {
    let resolver = env.resolver.clone();
    if crate::mux_client::tcp_enabled(outbound) {
        if let Some(app) = env.app.as_ref() {
            let arc = app
                .get_outbound(&outbound.tag)
                .unwrap_or_else(|| Arc::new(outbound.clone()));
            return crate::mux_client::dial_tcp(app, &arc, target).await;
        }
    }
    match &outbound.protocol {
        OutboundProtocol::Freedom(cfg) => {
            match evaluate_freedom(cfg, target, inbound_protocol, "tcp", resolver.as_deref()).await? {
                FreedomVerdict::Allow(dest) => {
                    if let (Some(tag), Some(app)) = (env.dialer_proxy.as_deref(), env.app.as_ref()) {
                        if env.depth < 8 {
                            if let Some(proxy) = app.get_outbound(tag) {
                                let mut proxy_env = DialEnv::from_outbound(&proxy, Some(app), env.depth + 1);
                                proxy_env.orig_ctx = env.orig_ctx.clone();
                                return Box::pin(dial_core(&proxy, &dest, inbound_protocol, &proxy_env)).await;
                            }
                            return Err(format!("dialerProxy outbound '{tag}' not found"));
                        }
                        return Err("dialerProxy chain is too deep".to_string());
                    }
                    let allow_unix = cfg.redirect.as_deref().is_some_and(|r| !r.is_empty());
                    dial_direct_opts(
                        &dest,
                        &cfg.domain_strategy,
                        resolver.as_deref(),
                        env.send_through.as_deref(),
                        env.sockopt.as_ref(),
                        allow_unix,
                    )
                    .await
                }
                FreedomVerdict::Block(delay) => {
                    Ok(Box::new(BlackholeStream::new(Duration::from_secs(delay))))
                }
            }
        }
        OutboundProtocol::Blackhole => Err("blocked by blackhole outbound".to_string()),
        OutboundProtocol::Socks(cfg) => {
            let base = connect_server(&cfg.server, &outbound.stream, env).await?;
            dial_socks(base, cfg, target).await
        }
        OutboundProtocol::Http(cfg) => {
            let base = connect_server(&cfg.server, &outbound.stream, env).await?;
            dial_http(base, cfg, target).await
        }
        OutboundProtocol::Vless(cfg) => {
            let base = if cfg.testpre > 0 && cfg.reverse.is_none() {
                match take_prewarmed(&cfg.server, &outbound.stream, cfg.testpre, env.clone()) {
                    Some(c) => c,
                    None => connect_server(&cfg.server, &outbound.stream, env).await?,
                }
            } else {
                connect_server(&cfg.server, &outbound.stream, env).await?
            };
            crate::proto::vless::dial(base, cfg, target).await
        }
        OutboundProtocol::Trojan(cfg) => {
            let base = connect_server(&cfg.server, &outbound.stream, env).await?;
            crate::proto::trojan::dial(base, cfg, target).await
        }
        OutboundProtocol::Shadowsocks(cfg) => {
            let base = connect_server(&cfg.server, &outbound.stream, env).await?;
            crate::proto::shadowsocks::dial(base, cfg, target).await
        }
        OutboundProtocol::Vmess(cfg) => {
            let base = connect_server(&cfg.server, &outbound.stream, env).await?;
            crate::proto::vmess::dial(base, cfg, target).await
        }
        OutboundProtocol::Dns(cfg) => {
            let resolver = resolver.ok_or_else(|| "dns outbound missing resolver".to_string())?;
            let (client, mut server) = tokio::io::duplex(131072);
            let cfg = cfg.clone();
            let target = target.clone();
            tokio::spawn(async move {
                loop {
                    let mut lb = [0u8; 2];
                    if server.read_exact(&mut lb).await.is_err() {
                        break;
                    }
                    let len = u16::from_be_bytes(lb) as usize;
                    if len == 0 || len > 65535 {
                        break;
                    }
                    let mut query = vec![0u8; len];
                    if server.read_exact(&mut query).await.is_err() {
                        break;
                    }
                    let Some(resp) = dns_outbound_answer(&resolver, &cfg, "tcp", &target, &query).await else {
                        continue;
                    };
                    if resp.len() > 65535 {
                        continue;
                    }
                    let mut out = Vec::with_capacity(2 + resp.len());
                    out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                    out.extend_from_slice(&resp);
                    if server.write_all(&out).await.is_err() {
                        break;
                    }
                }
            });
            Ok(Box::new(client))
        }
        OutboundProtocol::Loopback(cfg) => {
            let app = env
                .app
                .as_ref()
                .ok_or_else(|| "loopback outbound requires app context".to_string())?;
            if env.depth >= 8 {
                return Err("loopback/dialerProxy chain is too deep".to_string());
            }
            let ctx = match env.orig_ctx.as_ref() {
                Some(origin) => {
                    let mut c = origin.clone();
                    c.inbound_tag = cfg.inbound_tag.clone();
                    c.network = Some(crate::net::Network::Tcp);
                    c.target_ips = match &target.address {
                        Address::Ip(ip) => vec![*ip],
                        Address::Domain(_) => Vec::new(),
                    };
                    c.resolved_target_ips = Vec::new();
                    c.target_port = target.port;
                    c.target_domain = target.address.domain().map(|s| s.to_string());
                    c.original_target = Some(format!("tcp:{}:{}", target.address, target.port));
                    c.route_target = None;
                    if c.inbound_name.is_none() {
                        c.inbound_name = Some("loopback".to_string());
                    }
                    c
                }
                None => crate::router::RouteContext {
                    inbound_tag: cfg.inbound_tag.clone(),
                    network: Some(crate::net::Network::Tcp),
                    source_ips: Vec::new(),
                    target_ips: match &target.address {
                        Address::Ip(ip) => vec![*ip],
                        Address::Domain(_) => Vec::new(),
                    },
                    resolved_target_ips: Vec::new(),
                    local_ips: Vec::new(),
                    source_port: 0,
                    target_port: target.port,
                    local_port: 0,
                    vless_route: 0,
                    target_domain: target.address.domain().map(|s| s.to_string()),
                    protocol: inbound_protocol.map(|s| s.to_string()),
                    user: None,
                    attrs: std::collections::HashMap::new(),
                    inbound_name: Some("loopback".to_string()),
                    level: None,
                    original_target: Some(format!("tcp:{}:{}", target.address, target.port)),
                    route_target: None,
                },
            };
            let decision = app.pick_route(&ctx).await?;
            let next = app
                .get_outbound(&decision.outbound_tag)
                .ok_or_else(|| format!("outbound {} not found", decision.outbound_tag))?;
            let mut next_env =
                DialEnv::from_outbound(&next, Some(app), env.depth.saturating_add(1));
            next_env.inbound_protocol = env.inbound_protocol.clone();
            next_env.orig_ctx = env.orig_ctx.clone();
            Box::pin(dial_core(&next, target, inbound_protocol, &next_env)).await
        }
    }
}

pub(crate) fn connect_server<'a>(
    server: &'a Destination,
    stream_spec: &'a StreamSpec,
    env: &'a DialEnv,
) -> Pin<Box<dyn Future<Output = Result<BoxedStream, String>> + Send + 'a>> {
    Box::pin(async move {
    if stream_spec.network == "splithttp" {
        return crate::xhttp::connect_client(server, stream_spec, env).await;
    }
    if stream_spec.network == "mkcp" {
        let cfg = stream_spec
            .kcp
            .as_ref()
            .map(|k| k.to_config())
            .unwrap_or_default();
        let kcp_base = crate::kcp::dial(
            server,
            &cfg,
            env.resolver.as_deref(),
            stream_spec.finalmask.as_ref(),
        )
        .await?;
        return crate::transport::connect_outbound(stream_spec, kcp_base, &server.address).await;
    }
    let base = if let Some(tag) = env.dialer_proxy.as_deref() {
        if env.depth >= 8 {
            return Err("dialerProxy chain is too deep".to_string());
        }
        let Some(app) = env.app.as_ref() else {
            return Err("dialerProxy requires app context".to_string());
        };
        let proxy = app
            .get_outbound(tag)
            .ok_or_else(|| format!("dialerProxy outbound '{tag}' not found"))?;
        let proxy_env = DialEnv::from_outbound(&proxy, Some(app), env.depth + 1);
        Box::pin(dial_core(&proxy, server, Some("tcp"), &proxy_env)).await?
    } else {
        let strategy = stream_spec
            .sockopt
            .as_ref()
            .and_then(|s| s.domain_strategy.as_deref())
            .unwrap_or("AsIs");
        dial_direct_opts(
            server,
            strategy,
            env.resolver.as_deref(),
            env.send_through.as_deref(),
            env.sockopt.as_ref(),
            false,
        )
        .await?
    };
    crate::transport::connect_outbound(stream_spec, base, &server.address).await
    })
}

pub(crate) async fn create_mux_connection(
    app: &Arc<crate::app::App>,
    outbound: &Arc<OutboundSpec>,
) -> Result<BoxedStream, String> {
    let env = DialEnv::from_outbound(outbound, Some(app), 0);
    match &outbound.protocol {
        OutboundProtocol::Vless(cfg) => {
            let base = connect_server(&cfg.server, &outbound.stream, &env).await?;
            crate::proto::vless::dial_mux(base, cfg).await
        }
        OutboundProtocol::Vmess(cfg) => {
            let base = connect_server(&cfg.server, &outbound.stream, &env).await?;
            crate::proto::vmess::dial_mux(base, cfg).await
        }
        _ => Err("mux is only supported for vless and vmess outbounds".to_string()),
    }
}

pub fn parse_redirect(r: &str, target: &Destination) -> Result<Destination, String> {
    if let Ok(d) = Destination::parse_host_port(r, target.port) {
        Ok(d)
    } else {
        Ok(Destination::new(Address::parse(r), target.port))
    }
}

pub(crate) async fn dial_direct(
    target: &Destination,
    strategy: &str,
    resolver: Option<&crate::dns::DnsResolver>,
) -> Result<BoxedStream, String> {
    dial_direct_opts(target, strategy, resolver, None, None, false).await
}

pub(crate) async fn dial_direct_opts(
    target: &Destination,
    strategy: &str,
    resolver: Option<&crate::dns::DnsResolver>,
    send_through: Option<&str>,
    sockopt: Option<&SockoptSettings>,
    allow_unix: bool,
) -> Result<BoxedStream, String> {
    let strategy = strategy.to_ascii_lowercase();
    match &target.address {
        Address::Ip(ip) => connect_tcp_addr(*ip, target.port, send_through, sockopt).await,
        Address::Domain(domain)
            if allow_unix && (domain.starts_with('/') || domain.starts_with('@')) =>
        {
            #[cfg(unix)]
            {
                let stream = tokio::net::UnixStream::connect(domain)
                    .await
                    .map_err(|e| format!("failed to dial unix socket {}: {}", domain, e))?;
                Ok(Box::new(stream))
            }
            #[cfg(not(unix))]
            {
                Err(format!("unix socket {} is not supported on this platform", domain))
            }
        }
        Address::Domain(domain) => {
            let ips = resolve_domain_ips(domain, target.port, &strategy, resolver).await?;
            let mut last_err = None;
            for ip in ips {
                match connect_tcp_addr(ip, target.port, send_through, sockopt).await {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last_err = Some(e),
                }
            }
            Err(format!(
                "failed to dial {}:{}: {}",
                domain,
                target.port,
                last_err.unwrap_or_else(|| "no address".to_string())
            ))
        }
    }
}

fn parse_send_through(send_through: Option<&str>) -> Result<Option<IpAddr>, String> {
    let Some(s) = send_through.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(Some(ip));
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            if let Ok(ip) = rest[..end].parse::<IpAddr>() {
                return Ok(Some(ip));
            }
        }
    }
    Err(format!("invalid sendThrough address '{s}'"))
}

#[cfg(target_os = "linux")]
unsafe fn socksetopt_int_checked(
    fd: i32,
    level: i32,
    opt: i32,
    val: i32,
    name: &str,
) -> Result<(), String> {
    let v = val;
    let rc = libc::setsockopt(
        fd,
        level,
        opt,
        &v as *const _ as *const libc::c_void,
        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
    );
    if rc != 0 {
        Err(format!(
            "failed to set {name}: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
unsafe fn socksetopt_str_checked(
    fd: i32,
    level: i32,
    opt: i32,
    val: &str,
    name: &str,
) -> Result<(), String> {
    let bytes = val.as_bytes();
    let rc = libc::setsockopt(
        fd,
        level,
        opt,
        bytes.as_ptr() as *const libc::c_void,
        bytes.len() as libc::socklen_t,
    );
    if rc != 0 {
        Err(format!(
            "failed to set {name}: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn tproxy_is_enabled(so: &SockoptSettings) -> bool {
    matches!(so.tproxy.as_str(), "tproxy" | "redirect")
}

#[cfg(target_os = "linux")]
fn parse_tfo_value(so: &SockoptSettings) -> i32 {
    if so.tcp_fast_open == 0 {
        -1
    } else if so.tcp_fast_open < 0 {
        0
    } else {
        so.tcp_fast_open
    }
}

#[cfg(target_os = "linux")]
fn apply_custom_sockopt_fd(
    fd: i32,
    so: &SockoptSettings,
    network: &str,
) -> Result<(), String> {
    for custom in &so.custom_sockopt {
        if !custom.system.is_empty() && custom.system != "linux" {
            continue;
        }
        if !network.starts_with(&custom.network) {
            continue;
        }
        if custom.opt.is_empty() {
            return Err("No opt!".to_string());
        }
        let opt: i32 = custom.opt.parse().unwrap_or(0);
        let level: i32 = if custom.level.is_empty() {
            6
        } else {
            custom.level.parse().unwrap_or(0)
        };
        match custom.kind.as_str() {
            "int" => {
                let value: i32 = custom.value.parse().unwrap_or(0);
                unsafe {
                    socksetopt_int_checked(
                        fd,
                        level,
                        opt,
                        value,
                        &format!("CustomSockoptInt({opt}, {value})"),
                    )?;
                }
            }
            "str" => unsafe {
                socksetopt_str_checked(
                    fd,
                    level,
                    opt,
                    &custom.value,
                    &format!("CustomSockoptString({opt}, {})", custom.value),
                )?;
            },
            other => return Err(format!("unknown CustomSockopt type: {other}")),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn apply_sockopt_fd(
    fd: i32,
    sockopt: Option<&SockoptSettings>,
    network: &str,
    _is_v6: bool,
) -> Result<(), String> {
    let Some(so) = sockopt else { return Ok(()) };
    unsafe {
        if let Some(mark) = so.mark.filter(|m| *m != 0) {
            socksetopt_int_checked(fd, libc::SOL_SOCKET, libc::SO_MARK, mark, "SO_MARK")?;
        }
        if let Some(iface) = &so.interface {
            let mut b = iface.as_bytes().to_vec();
            b.push(0);
            let rc = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                b.as_ptr() as *const libc::c_void,
                b.len() as libc::socklen_t,
            );
            if rc != 0 {
                return Err(format!(
                    "failed to set Interface: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        if network.starts_with("tcp") {
            let tfo = parse_tfo_value(so);
            if tfo >= 0 {
                let v = if tfo > 0 { 1 } else { 0 };
                socksetopt_int_checked(
                    fd,
                    libc::IPPROTO_TCP,
                    30,
                    v,
                    "TCP_FASTOPEN_CONNECT",
                )?;
            }
            if so.tcp_keepalive_idle.is_some() || so.tcp_keepalive_interval.is_some() {
                let idle = so.tcp_keepalive_idle.unwrap_or(0);
                let interval = so.tcp_keepalive_interval.unwrap_or(0);
                if idle < 0 || interval < 0 {
                    socksetopt_int_checked(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_KEEPALIVE,
                        0,
                        "SO_KEEPALIVE",
                    )?;
                } else {
                    if idle > 0 {
                        socksetopt_int_checked(
                            fd,
                            libc::IPPROTO_TCP,
                            libc::TCP_KEEPIDLE,
                            idle,
                            "TCP_KEEPIDLE",
                        )?;
                    }
                    if interval > 0 {
                        socksetopt_int_checked(
                            fd,
                            libc::IPPROTO_TCP,
                            libc::TCP_KEEPINTVL,
                            interval,
                            "TCP_KEEPINTVL",
                        )?;
                    }
                    if idle > 0 || interval > 0 {
                        socksetopt_int_checked(
                            fd,
                            libc::SOL_SOCKET,
                            libc::SO_KEEPALIVE,
                            1,
                            "SO_KEEPALIVE",
                        )?;
                    }
                }
            }
            if let Some(cong) = &so.tcp_congestion {
                socksetopt_str_checked(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_CONGESTION,
                    cong,
                    "TCP_CONGESTION",
                )?;
            }
            if let Some(v) = so.tcp_max_seg.filter(|v| *v > 0) {
                socksetopt_int_checked(fd, libc::IPPROTO_TCP, libc::TCP_MAXSEG, v, "TCP_MAXSEG")?;
            }
            if let Some(v) = so.tcp_window_clamp.filter(|v| *v > 0) {
                socksetopt_int_checked(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_WINDOW_CLAMP,
                    v,
                    "TCP_WINDOW_CLAMP",
                )?;
            }
            if let Some(v) = so.tcp_user_timeout.filter(|v| *v > 0) {
                socksetopt_int_checked(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_USER_TIMEOUT,
                    v,
                    "TCP_USER_TIMEOUT",
                )?;
            }
        }
        apply_custom_sockopt_fd(fd, so, network)?;
        if tproxy_is_enabled(so) {
            socksetopt_int_checked(fd, libc::SOL_IP, 19, 1, "IP_TRANSPARENT")?;
        }
        if so.v6only {
            socksetopt_int_checked(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                1,
                "IPV6_V6ONLY",
            )?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn apply_inbound_sockopt_fd(
    fd: i32,
    sockopt: Option<&SockoptSettings>,
    network: &str,
    _is_v6: bool,
) -> Result<(), String> {
    let Some(so) = sockopt else { return Ok(()) };
    unsafe {
        if let Some(mark) = so.mark.filter(|m| *m != 0) {
            socksetopt_int_checked(fd, libc::SOL_SOCKET, libc::SO_MARK, mark, "SO_MARK")?;
        }
        if network.starts_with("tcp") {
            let tfo = parse_tfo_value(so);
            if tfo >= 0 {
                socksetopt_int_checked(fd, libc::IPPROTO_TCP, 23, tfo, "TCP_FASTOPEN")?;
            }
            let idle = so.tcp_keepalive_idle;
            let interval = so.tcp_keepalive_interval;
            if interval.unwrap_or(0) > 0 || idle.unwrap_or(0) > 0 {
                if let Some(v) = interval.filter(|v| *v > 0) {
                    socksetopt_int_checked(
                        fd,
                        libc::IPPROTO_TCP,
                        libc::TCP_KEEPINTVL,
                        v,
                        "TCP_KEEPINTVL",
                    )?;
                }
                if let Some(v) = idle.filter(|v| *v > 0) {
                    socksetopt_int_checked(
                        fd,
                        libc::IPPROTO_TCP,
                        libc::TCP_KEEPIDLE,
                        v,
                        "TCP_KEEPIDLE",
                    )?;
                }
                socksetopt_int_checked(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1, "SO_KEEPALIVE")?;
            } else if idle.unwrap_or(0) < 0 || interval.unwrap_or(0) < 0 {
                socksetopt_int_checked(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 0, "SO_KEEPALIVE")?;
            }
            if let Some(cong) = &so.tcp_congestion {
                socksetopt_str_checked(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_CONGESTION,
                    cong,
                    "TCP_CONGESTION",
                )?;
            }
            if let Some(v) = so.tcp_window_clamp.filter(|v| *v > 0) {
                socksetopt_int_checked(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_WINDOW_CLAMP,
                    v,
                    "TCP_WINDOW_CLAMP",
                )?;
            }
            if let Some(v) = so.tcp_user_timeout.filter(|v| *v > 0) {
                socksetopt_int_checked(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_USER_TIMEOUT,
                    v,
                    "TCP_USER_TIMEOUT",
                )?;
            }
            if let Some(v) = so.tcp_max_seg.filter(|v| *v > 0) {
                socksetopt_int_checked(fd, libc::IPPROTO_TCP, libc::TCP_MAXSEG, v, "TCP_MAXSEG")?;
            }
            apply_custom_sockopt_fd(fd, so, network)?;
        }
        if tproxy_is_enabled(so) {
            socksetopt_int_checked(fd, libc::SOL_IP, 19, 1, "IP_TRANSPARENT")?;
        }
        if so.v6only {
            socksetopt_int_checked(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                1,
                "IPV6_V6ONLY",
            )?;
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn apply_sockopt_fd(
    _fd: i32,
    _sockopt: Option<&SockoptSettings>,
    _network: &str,
    _is_v6: bool,
) -> Result<(), String> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn apply_inbound_sockopt_fd(
    _fd: i32,
    _sockopt: Option<&SockoptSettings>,
    _network: &str,
    _is_v6: bool,
) -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn connect_mptcp_blocking(
    ip: IpAddr,
    port: u16,
    local_ip: Option<IpAddr>,
    sockopt: Option<&SockoptSettings>,
) -> Result<std::net::TcpStream, String> {
    use std::os::fd::FromRawFd;
    let v6 = ip.is_ipv6();
    let domain = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    unsafe {
        let fd = libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 262);
        if fd < 0 {
            return Err(format!(
                "failed to create MPTCP socket: {}",
                std::io::Error::last_os_error()
            ));
        }
        if let Err(e) = apply_sockopt_fd(fd, sockopt, if v6 { "tcp6" } else { "tcp4" }, v6) {
            crate::log_info!("failed to apply socket options: {}", e);
        }
        if let Some(local_ip) = local_ip {
            let local = SocketAddr::new(local_ip, 0);
            let (storage, len) = socket_addr_to_storage(local);
            if libc::bind(
                fd,
                &storage as *const _ as *const libc::sockaddr,
                len,
            ) < 0
            {
                let e = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(format!("failed to bind MPTCP sendThrough {local_ip}: {e}"));
            }
        }
        let target = SocketAddr::new(ip, port);
        let (storage, len) = socket_addr_to_storage(target);
        if libc::connect(
            fd,
            &storage as *const _ as *const libc::sockaddr,
            len,
        ) < 0
        {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("failed to dial MPTCP {ip}:{port}: {e}"));
        }
        let std_stream = std::net::TcpStream::from_raw_fd(fd);
        Ok(std_stream)
    }
}

#[cfg(target_os = "linux")]
fn socket_addr_to_storage(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sin = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        SocketAddr::V6(v6) => {
            let sin6 = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    }
}

async fn connect_tcp_addr(
    ip: IpAddr,
    port: u16,
    send_through: Option<&str>,
    sockopt: Option<&SockoptSettings>,
) -> Result<BoxedStream, String> {
    let local_ip = parse_send_through(send_through)?;
    if let Some(ip_local) = local_ip {
        if ip_local.is_ipv6() != ip.is_ipv6() {
            return Err(format!(
                "sendThrough {ip_local} family does not match target {ip}"
            ));
        }
    }
    if let Some(so) = sockopt {
        let idle = so.tcp_keepalive_idle.unwrap_or(0);
        let interval = so.tcp_keepalive_interval.unwrap_or(0);
        if (idle as i64) * (interval as i64) < 0 {
            return Err(format!(
                "invalid TcpKeepAliveIdle or TcpKeepAliveInterval value: {idle} {interval}"
            ));
        }
    }
    if cfg!(target_os = "linux")
        && sockopt.map(|s| s.tcp_mptcp).unwrap_or(false)
    {
        #[cfg(target_os = "linux")]
        {
            let so = sockopt.cloned();
            let stream = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                tokio::task::spawn_blocking(move || {
                    connect_mptcp_blocking(ip, port, local_ip, so.as_ref())
                }),
            )
            .await
            .map_err(|_| format!("mptcp dial {ip}:{port} timed out"))?
            .map_err(|e| format!("mptcp dial task failed: {e}"))??;
            stream
                .set_nonblocking(true)
                .map_err(|e| format!("failed to set MPTCP socket nonblocking: {e}"))?;
            let stream = tokio::net::TcpStream::from_std(stream)
                .map_err(|e| format!("failed to register MPTCP socket: {e}"))?;
            let _ = stream.set_nodelay(true);
            crate::proxy::tune_tcp_socket(&stream);
            return Ok(Box::new(stream));
        }
    }
    let socket = if ip.is_ipv6() {
        TcpSocket::new_v6().map_err(|e| format!("failed to create tcp6 socket: {e}"))?
    } else {
        TcpSocket::new_v4().map_err(|e| format!("failed to create tcp4 socket: {e}"))?
    };
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if let Err(e) = apply_sockopt_fd(
            socket.as_raw_fd(),
            sockopt,
            if ip.is_ipv6() { "tcp6" } else { "tcp4" },
            ip.is_ipv6(),
        ) {
            crate::log_info!("failed to apply socket options: {}", e);
        }
    }
    if let Some(local_ip) = local_ip {
        socket
            .bind(std::net::SocketAddr::new(local_ip, 0))
            .map_err(|e| format!("failed to bind sendThrough {local_ip}: {e}"))?;
    }
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        socket.connect(std::net::SocketAddr::new(ip, port)),
    )
    .await
    .map_err(|_| format!("dial {ip}:{port} timed out"))?
    .map_err(|e| format!("failed to dial {ip}:{port}: {e}"))?;
    let _ = stream.set_nodelay(true);
    crate::proxy::tune_tcp_socket(&stream);
    Ok(Box::new(stream))
}

async fn dial_socks(mut stream: BoxedStream, cfg: &SocksClientConfig, target: &Destination) -> Result<BoxedStream, String> {
    let has_auth = !cfg.username.is_empty() || !cfg.password.is_empty();
    if has_auth {
        stream
            .write_all(&[0x05, 0x02, 0x00, 0x02])
            .await
            .map_err(|e| e.to_string())?;
    } else {
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| e.to_string())?;
    }
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.map_err(|e| e.to_string())?;
    if resp[0] != 0x05 {
        return Err("invalid socks server response".to_string());
    }
    match resp[1] {
        0x00 => {}
        0x02 => {
            if !has_auth {
                return Err("socks server requires authentication".to_string());
            }
            let user = cfg.username.as_bytes();
            let pass = cfg.password.as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err("socks credentials too long".to_string());
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.push(0x01);
            auth.push(user.len() as u8);
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            stream.write_all(&auth).await.map_err(|e| e.to_string())?;
            let mut ar = [0u8; 2];
            stream.read_exact(&mut ar).await.map_err(|e| e.to_string())?;
            if ar[1] != 0x00 {
                return Err("socks authentication failed".to_string());
            }
        }
        other => return Err(format!("unsupported socks auth method {other}")),
    }
    let mut req = vec![0x05, 0x01, 0x00];
    encode_socks_addr(&mut req, &target.address, target.port);
    stream.write_all(&req).await.map_err(|e| e.to_string())?;
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    if hdr[1] != 0x00 {
        return Err(format!("socks connect failed with code {}", hdr[1]));
    }
    match hdr[3] {
        0x01 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(|e| e.to_string())?;
            let mut b = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        }
        0x04 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        }
        other => return Err(format!("invalid socks address type {other}")),
    }
    Ok(stream)
}

pub fn encode_socks_addr(out: &mut Vec<u8>, addr: &Address, port: u16) {
    match addr {
        Address::Ip(std::net::IpAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        Address::Ip(std::net::IpAddr::V6(v6)) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
        Address::Domain(d) => {
            let b = d.as_bytes();
            let len = b.len().min(255);
            out.push(0x03);
            out.push(len as u8);
            out.extend_from_slice(&b[..len]);
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
}

async fn dial_http(mut stream: BoxedStream, cfg: &HttpClientConfig, target: &Destination) -> Result<BoxedStream, String> {
    let mut req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n"
    );
    if !cfg.username.is_empty() || !cfg.password.is_empty() {
        let creds = base64_encode(format!("{}:{}", cfg.username, cfg.password).as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {creds}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    // Read response headers byte-by-byte so no tunnel bytes are swallowed.
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    loop {
        stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        head.push(b[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > 65536 {
            return Err("http proxy response too large".to_string());
        }
    }
    let head_str = String::from_utf8_lossy(&head);
    let status = head_str.lines().next().unwrap_or("");
    let ok = status
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .map(|c| (200..300).contains(&c))
        .unwrap_or(false);
    if !ok {
        return Err(format!("http proxy CONNECT failed: {}", status.trim()));
    }
    Ok(stream)
}

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub async fn resolve_udp_target(
    target: &Destination,
    strategy: &str,
) -> Result<std::net::SocketAddr, String> {
    resolve_udp_target_with(target, strategy, None).await
}

pub async fn resolve_udp_target_with(
    target: &Destination,
    strategy: &str,
    resolver: Option<&crate::dns::DnsResolver>,
) -> Result<std::net::SocketAddr, String> {
    let strategy = strategy.to_ascii_lowercase();
    match &target.address {
        Address::Ip(ip) => Ok(std::net::SocketAddr::new(*ip, target.port)),
        Address::Domain(domain) => {
            let ips = if let Some(resolver) = resolver {
                resolver.resolve(domain, target.port, Some(&strategy)).await?
            } else {
                tokio::net::lookup_host((domain.as_str(), target.port))
                    .await
                    .map_err(|e| format!("failed to resolve {domain}: {e}"))?
                    .map(|a| a.ip())
                    .collect()
            };
            ips.into_iter()
                .next()
                .map(|ip| std::net::SocketAddr::new(ip, target.port))
                .ok_or_else(|| format!("no address for {domain}"))
        }
    }
}

pub fn effective_udp_target(
    outbound: &OutboundSpec,
    target: &Destination,
) -> Result<Destination, String> {
    match &outbound.protocol {
        OutboundProtocol::Freedom(cfg) => {
            if let Some(r) = &cfg.redirect {
                if !r.is_empty() {
                    return parse_redirect(r, target);
                }
            }
            Ok(target.clone())
        }
        _ => Ok(target.clone()),
    }
}

struct DnsPacketReader {
    rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
}

impl crate::app::PacketReader for DnsPacketReader {
    fn read_packet<'a>(
        &'a mut self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<Option<Vec<u8>>>> + Send + 'a>,
    > {
        Box::pin(async move { Ok(self.rx.recv().await) })
    }
}

struct DnsPacketWriter {
    resolver: std::sync::Arc<crate::dns::DnsResolver>,
    cfg: DnsOutboundConfig,
    target: Destination,
    network: String,
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
}

impl crate::app::PacketWriter for DnsPacketWriter {
    fn write_packet<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(resp) = dns_outbound_answer(
                &self.resolver,
                &self.cfg,
                &self.network,
                &self.target,
                data,
            )
            .await
            {
                let _ = self.tx.send(resp);
            }
            Ok(())
        })
    }
}

async fn dns_outbound_answer(
    resolver: &std::sync::Arc<crate::dns::DnsResolver>,
    cfg: &DnsOutboundConfig,
    network: &str,
    target: &Destination,
    query: &[u8],
) -> Option<Vec<u8>> {
    let q = crate::dns::parse_query(query).ok()?;
    let rule = cfg.rules.iter().find(|r| {
        let qtype_ok = r
            .qtypes
            .as_ref()
            .map(|qs| qs.is_empty() || qs.contains(&q.qtype))
            .unwrap_or(true);
        let dom_ok = r.domains.is_empty() || r.domains.iter().any(|d| d.matches(&q.name));
        qtype_ok && dom_ok
    });
    let action = match rule {
        Some(r) => r.action.as_str(),
        None => {
            if q.qtype == 1 || q.qtype == 28 {
                "hijack"
            } else {
                "return"
            }
        }
    };
    let rcode = rule.map(|r| r.rcode).unwrap_or(0);
    match action {
        "drop" => None,
        "return" => Some(crate::dns::build_response(&q, &[], rcode, 60)),
        "direct" => {
            let addr = cfg.rewrite_address.clone().unwrap_or_else(|| match &target.address {
                Address::Ip(ip) => ip.to_string(),
                Address::Domain(d) => d.clone(),
            });
            let port = if cfg.rewrite_port != 0 {
                cfg.rewrite_port
            } else if target.port != 0 {
                target.port
            } else {
                53
            };
            let net = if cfg.rewrite_network.is_empty() {
                network
            } else {
                cfg.rewrite_network.as_str()
            };
            match crate::dns::forward_to(net, &addr, port, query).await {
                Ok(resp) => Some(resp),
                Err(_) => Some(crate::dns::build_response(&q, &[], 2, 60)),
            }
        }
        "hijack" => {
            let strategy = if q.qtype == 1 {
                Some("ForceIPv4")
            } else if q.qtype == 28 {
                Some("ForceIPv6")
            } else {
                None
            };
            match resolver.resolve_for_dns(&q.name, 53, strategy).await {
                Ok(ips) => Some(crate::dns::build_response(&q, &ips, 0, 60)),
                Err(e) => Some(crate::dns::build_response(&q, &[], e.rcode(), 60)),
            }
        }
        _ => Some(crate::dns::build_response(&q, &[], rcode, 60)),
    }
}

pub async fn dial_udp(
    outbound: &OutboundSpec,
    target: &Destination,
    app: Option<&Arc<crate::app::App>>,
) -> Result<
    (
        Box<dyn crate::app::PacketReader>,
        Box<dyn crate::app::PacketWriter>,
    ),
    String,
> {
    dial_udp_with_inbound(outbound, target, None, app).await
}

pub async fn dial_udp_with_inbound(
    outbound: &OutboundSpec,
    target: &Destination,
    inbound_protocol: Option<&str>,
    app: Option<&Arc<crate::app::App>>,
) -> Result<
    (
        Box<dyn crate::app::PacketReader>,
        Box<dyn crate::app::PacketWriter>,
    ),
    String,
> {
    dial_udp_with_context(outbound, target, inbound_protocol, app, None).await
}

pub async fn dial_udp_with_context(
    outbound: &OutboundSpec,
    target: &Destination,
    inbound_protocol: Option<&str>,
    app: Option<&Arc<crate::app::App>>,
    route_ctx: Option<&crate::router::RouteContext>,
) -> Result<
    (
        Box<dyn crate::app::PacketReader>,
        Box<dyn crate::app::PacketWriter>,
    ),
    String,
> {
    let mut env = DialEnv::from_outbound(outbound, app, 0);
    env.inbound_protocol = inbound_protocol.map(|s| s.to_string());
    env.orig_ctx = route_ctx.cloned();
    dial_udp_core(outbound, target, &env).await
}

pub(crate) async fn dial_udp_core(
    outbound: &OutboundSpec,
    target: &Destination,
    env: &DialEnv,
) -> Result<
    (
        Box<dyn crate::app::PacketReader>,
        Box<dyn crate::app::PacketWriter>,
    ),
    String,
> {
    let resolver = env.resolver.clone();
    match crate::mux_client::udp_decision(outbound, target) {
        crate::mux_client::UdpMuxDecision::Reject443 => {
            return Err("XUDP rejected UDP/443 traffic".to_string());
        }
        crate::mux_client::UdpMuxDecision::Mux {
            separate,
            max_concurrency,
        } => {
            if let Some(app) = env.app.as_ref() {
                let arc = app
                    .get_outbound(&outbound.tag)
                    .unwrap_or_else(|| Arc::new(outbound.clone()));
                return crate::mux_client::dial_udp(
                    app,
                    &arc,
                    target,
                    separate,
                    max_concurrency,
                )
                .await;
            }
        }
        crate::mux_client::UdpMuxDecision::Direct => {}
    }
    match &outbound.protocol {
        OutboundProtocol::Vless(cfg) => {
            let base = connect_server(&cfg.server, &outbound.stream, env).await?;
            crate::proto::vless::dial_udp(base, cfg, target).await
        }
        OutboundProtocol::Trojan(cfg) => {
            let base = connect_server(&cfg.server, &outbound.stream, env).await?;
            crate::proto::trojan::dial_udp(base, cfg, target).await
        }
        OutboundProtocol::Vmess(cfg) => {
            let base = connect_server(&cfg.server, &outbound.stream, env).await?;
            crate::proto::vmess::dial_udp(base, cfg, target).await
        }
        OutboundProtocol::Socks(cfg) => {
            let base = connect_server(&cfg.server, &outbound.stream, env).await?;
            dial_socks_udp(base, cfg, target, env).await
        }
        OutboundProtocol::Shadowsocks(cfg) => dial_shadowsocks_udp(cfg, target, env).await,
        OutboundProtocol::Dns(cfg) => {
            let resolver = resolver.ok_or_else(|| "dns outbound missing resolver".to_string())?;
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            Ok((
                Box::new(DnsPacketReader { rx }),
                Box::new(DnsPacketWriter {
                    resolver,
                    cfg: cfg.clone(),
                    target: target.clone(),
                    network: "udp".to_string(),
                    tx,
                }),
            ))
        }
        OutboundProtocol::Http(_) => Err("UDP is not supported by HTTP outbound".to_string()),
        OutboundProtocol::Freedom(cfg) => {
            let checked = match evaluate_freedom(
                cfg,
                target,
                env.inbound_protocol.as_deref(),
                "udp",
                resolver.as_deref(),
            )
            .await?
            {
                FreedomVerdict::Allow(d) => d,
                FreedomVerdict::Block(_) => {
                    return Ok((
                        Box::new(NullUdpReader),
                        Box::new(NullUdpWriter),
                    ))
                }
            };
            if let (Some(tag), Some(app)) = (env.dialer_proxy.as_deref(), env.app.as_ref()) {
                if env.depth < 8 {
                    if let Some(proxy) = app.get_outbound(tag) {
                        let mut proxy_env = DialEnv::from_outbound(&proxy, Some(app), env.depth + 1);
                        proxy_env.inbound_protocol = env.inbound_protocol.clone();
                        proxy_env.orig_ctx = env.orig_ctx.clone();
                        return Box::pin(dial_udp_core(&proxy, &checked, &proxy_env)).await;
                    }
                    return Err(format!("dialerProxy outbound '{tag}' not found"));
                }
                return Err("dialerProxy chain is too deep".to_string());
            }
            let remote = resolve_udp_target_with(
                &checked,
                &cfg.domain_strategy,
                resolver.as_deref(),
            )
            .await?;
            let local_ip = parse_send_through(env.send_through.as_deref())?;
            let sock = std::sync::Arc::new(udp_connect_opts(
                remote,
                local_ip,
                env.sockopt.as_ref(),
            )?);
            Ok((
                Box::new(RawUdpReader { sock: sock.clone() }),
                Box::new(RawUdpWriter { sock }),
            ))
        }
        OutboundProtocol::Blackhole => Err("blocked by blackhole outbound".to_string()),
        OutboundProtocol::Loopback(cfg) => {
            let app = env
                .app
                .as_ref()
                .ok_or_else(|| "loopback outbound requires app context".to_string())?;
            if env.depth >= 8 {
                return Err("loopback/dialerProxy chain is too deep".to_string());
            }
            let ctx = match env.orig_ctx.as_ref() {
                Some(origin) => {
                    let mut c = origin.clone();
                    c.inbound_tag = cfg.inbound_tag.clone();
                    c.network = Some(crate::net::Network::Udp);
                    c.target_ips = match &target.address {
                        Address::Ip(ip) => vec![*ip],
                        Address::Domain(_) => Vec::new(),
                    };
                    c.resolved_target_ips = Vec::new();
                    c.target_port = target.port;
                    c.target_domain = target.address.domain().map(|s| s.to_string());
                    c.original_target = Some(format!("udp:{}:{}", target.address, target.port));
                    c.route_target = None;
                    if c.inbound_name.is_none() {
                        c.inbound_name = Some("loopback".to_string());
                    }
                    c
                }
                None => crate::router::RouteContext {
                    inbound_tag: cfg.inbound_tag.clone(),
                    network: Some(crate::net::Network::Udp),
                    source_ips: Vec::new(),
                    target_ips: match &target.address {
                        Address::Ip(ip) => vec![*ip],
                        Address::Domain(_) => Vec::new(),
                    },
                    resolved_target_ips: Vec::new(),
                    local_ips: Vec::new(),
                    source_port: 0,
                    target_port: target.port,
                    local_port: 0,
                    vless_route: 0,
                    target_domain: target.address.domain().map(|s| s.to_string()),
                    protocol: env.inbound_protocol.clone(),
                    user: None,
                    attrs: std::collections::HashMap::new(),
                    inbound_name: Some("loopback".to_string()),
                    level: None,
                    original_target: Some(format!("udp:{}:{}", target.address, target.port)),
                    route_target: None,
                },
            };
            let decision = app.pick_route(&ctx).await?;
            let next = app
                .get_outbound(&decision.outbound_tag)
                .ok_or_else(|| format!("outbound {} not found", decision.outbound_tag))?;
            let mut next_env =
                DialEnv::from_outbound(&next, Some(app), env.depth.saturating_add(1));
            next_env.inbound_protocol = env.inbound_protocol.clone();
            next_env.orig_ctx = env.orig_ctx.clone();
            Box::pin(dial_udp_core(&next, target, &next_env)).await
        }
    }
}

fn socks_has_auth(cfg: &SocksClientConfig) -> bool {
    !cfg.username.is_empty() || !cfg.password.is_empty()
}

async fn socks_negotiate(mut stream: BoxedStream, cfg: &SocksClientConfig) -> Result<BoxedStream, String> {
    let has_auth = socks_has_auth(cfg);
    if has_auth {
        stream
            .write_all(&[0x05, 0x02, 0x00, 0x02])
            .await
            .map_err(|e| e.to_string())?;
    } else {
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| e.to_string())?;
    }
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.map_err(|e| e.to_string())?;
    if resp[0] != 0x05 {
        return Err("invalid socks server response".to_string());
    }
    match resp[1] {
        0x00 => {}
        0x02 => {
            if !has_auth {
                return Err("socks server requires authentication".to_string());
            }
            let user = cfg.username.as_bytes();
            let pass = cfg.password.as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err("socks credentials too long".to_string());
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.push(0x01);
            auth.push(user.len() as u8);
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            stream.write_all(&auth).await.map_err(|e| e.to_string())?;
            let mut ar = [0u8; 2];
            stream.read_exact(&mut ar).await.map_err(|e| e.to_string())?;
            if ar[1] != 0x00 {
                return Err("socks authentication failed".to_string());
            }
        }
        other => return Err(format!("unsupported socks auth method {other}")),
    }
    Ok(stream)
}

async fn socks_read_addr<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
    atyp: u8,
) -> Result<(Address, u16), String> {
    let addr = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            Address::Ip(std::net::Ipv4Addr::from(b).into())
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            let mut b = vec![0u8; l[0] as usize];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            Address::Domain(String::from_utf8_lossy(&b).to_string())
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            Address::Ip(std::net::Ipv6Addr::from(b).into())
        }
        other => return Err(format!("invalid socks address type {other}")),
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await.map_err(|e| e.to_string())?;
    Ok((addr, u16::from_be_bytes(port)))
}

struct RawUdpReader {
    sock: std::sync::Arc<tokio::net::UdpSocket>,
}

impl RawUdpReader {
    async fn read_next(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; 65535];
        loop {
            match self.sock.recv(&mut buf).await {
                Ok(n) => return Ok(Some(buf[..n].to_vec())),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

impl crate::app::PacketReader for RawUdpReader {
    fn read_packet<'a>(
        &'a mut self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<Option<Vec<u8>>>> + Send + 'a>,
    > {
        Box::pin(self.read_next())
    }
}

struct RawUdpWriter {
    sock: std::sync::Arc<tokio::net::UdpSocket>,
}

impl RawUdpWriter {
    async fn write_next(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.sock.send(data).await?;
        Ok(())
    }
}

impl crate::app::PacketWriter for RawUdpWriter {
    fn write_packet<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + 'a>,
    > {
        Box::pin(self.write_next(data))
    }
}

struct NullUdpReader;

impl crate::app::PacketReader for NullUdpReader {
    fn read_packet<'a>(
        &'a mut self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<Option<Vec<u8>>>> + Send + 'a>,
    > {
        Box::pin(async { Ok(None) })
    }
}

struct NullUdpWriter;

impl crate::app::PacketWriter for NullUdpWriter {
    fn write_packet<'a>(
        &'a mut self,
        _data: &'a [u8],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + 'a>,
    > {
        Box::pin(async { Ok(()) })
    }
}

fn udp_connect_opts(
    remote: SocketAddr,
    local_ip: Option<IpAddr>,
    sockopt: Option<&SockoptSettings>,
) -> Result<tokio::net::UdpSocket, String> {
    #[cfg(target_os = "linux")]
    use std::os::fd::FromRawFd;
    let v6 = remote.is_ipv6();
    if let Some(ip) = local_ip {
        if ip.is_ipv6() != v6 {
            return Err(format!(
                "sendThrough {ip} family does not match target {}",
                remote.ip()
            ));
        }
    }
    #[cfg(target_os = "linux")]
    unsafe {
        let domain = if v6 { libc::AF_INET6 } else { libc::AF_INET };
        let fd = libc::socket(
            domain,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        );
        if fd < 0 {
            return Err(format!(
                "failed to create udp socket: {}",
                std::io::Error::last_os_error()
            ));
        }
        let network = if v6 { "udp6" } else { "udp4" };
        if let Err(e) = apply_sockopt_fd(fd, sockopt, network, v6) {
            crate::log_info!("failed to apply socket options: {}", e);
        }
        let bind_ip = local_ip.unwrap_or_else(|| {
            if v6 {
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
            }
        });
        let local = SocketAddr::new(bind_ip, 0);
        let (storage, len) = socket_addr_to_storage(local);
        if libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) < 0 {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("failed to bind udp socket {}: {e}", local));
        }
        let (storage, len) = socket_addr_to_storage(remote);
        if libc::connect(fd, &storage as *const _ as *const libc::sockaddr, len) < 0 {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("failed to connect udp socket {remote}: {e}"));
        }
        let std_sock = std::net::UdpSocket::from_raw_fd(fd);
        tokio::net::UdpSocket::from_std(std_sock)
            .map_err(|e| format!("failed to register udp socket: {e}"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sockopt;
        let bind_ip = local_ip.unwrap_or_else(|| {
            if v6 {
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
            }
        });
        let std_sock = std::net::UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .map_err(|e| format!("failed to bind udp socket: {e}"))?;
        std_sock
            .connect(remote)
            .map_err(|e| format!("failed to connect udp socket {remote}: {e}"))?;
        std_sock
            .set_nonblocking(true)
            .map_err(|e| format!("failed to set udp nonblocking: {e}"))?;
        tokio::net::UdpSocket::from_std(std_sock)
            .map_err(|e| format!("failed to register udp socket: {e}"))
    }
}

async fn dial_socks_udp(
    stream: BoxedStream,
    cfg: &SocksClientConfig,
    target: &Destination,
    env: &DialEnv,
) -> Result<
    (
        Box<dyn crate::app::PacketReader>,
        Box<dyn crate::app::PacketWriter>,
    ),
    String,
> {
    let mut stream = socks_negotiate(stream, cfg).await?;
    let mut req = vec![0x05, 0x03, 0x00];
    encode_socks_addr(
        &mut req,
        &Address::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
        0,
    );
    stream.write_all(&req).await.map_err(|e| e.to_string())?;
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!("socks udp associate failed with code {}", hdr[1]));
    }
    let (bnd_addr, bnd_port) = socks_read_addr(&mut stream, hdr[3]).await?;
    let resolver = env.resolver.as_deref();
    let server_sa = resolve_udp_target_with(&cfg.server, "AsIs", resolver).await?;
    let relay = match bnd_addr {
        Address::Ip(ip) => {
            if ip.is_unspecified() {
                std::net::SocketAddr::new(server_sa.ip(), bnd_port)
            } else {
                std::net::SocketAddr::new(ip, bnd_port)
            }
        }
        Address::Domain(domain) => {
            let dest = Destination::new(Address::Domain(domain), bnd_port);
            resolve_udp_target_with(&dest, "AsIs", resolver).await?
        }
    };
    let local_ip = parse_send_through(env.send_through.as_deref())?;
    let sock = udp_connect_opts(relay, local_ip, env.sockopt.as_ref())?;
    let shared = std::sync::Arc::new(sock);
    let mut hdr_prefix = Vec::with_capacity(32);
    hdr_prefix.extend_from_slice(&[0x00, 0x00, 0x00]);
    encode_socks_addr(&mut hdr_prefix, &target.address, target.port);
    Ok((
        Box::new(SocksUdpReader {
            sock: shared.clone(),
        }),
        Box::new(SocksUdpWriter {
            sock: shared,
            hdr: hdr_prefix,
            _control: stream,
        }),
    ))
}

struct SocksUdpReader {
    sock: std::sync::Arc<tokio::net::UdpSocket>,
}

impl SocksUdpReader {
    async fn read_next(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; 65535];
        loop {
            let n = match self.sock.recv(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::ConnectionRefused {
                        continue;
                    }
                    return Err(e);
                }
            };
            if n < 4 {
                continue;
            }
            if buf[2] != 0 {
                continue;
            }
            let skip = match buf[3] {
                0x01 => 10usize,
                0x04 => 22usize,
                0x03 => {
                    if n < 5 {
                        continue;
                    }
                    7 + buf[4] as usize
                }
                _ => continue,
            };
            if n <= skip {
                return Ok(Some(Vec::new()));
            }
            return Ok(Some(buf[skip..n].to_vec()));
        }
    }
}

impl crate::app::PacketReader for SocksUdpReader {
    fn read_packet<'a>(
        &'a mut self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<Option<Vec<u8>>>> + Send + 'a>,
    > {
        Box::pin(self.read_next())
    }
}

struct SocksUdpWriter {
    sock: std::sync::Arc<tokio::net::UdpSocket>,
    hdr: Vec<u8>,
    _control: BoxedStream,
}

impl SocksUdpWriter {
    async fn write_next(&mut self, data: &[u8]) -> std::io::Result<()> {
        if self.hdr.len() + data.len() > 65507 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "socks udp packet too large",
            ));
        }
        let mut frame = Vec::with_capacity(self.hdr.len() + data.len());
        frame.extend_from_slice(&self.hdr);
        frame.extend_from_slice(data);
        self.sock.send(&frame).await?;
        Ok(())
    }
}

impl crate::app::PacketWriter for SocksUdpWriter {
    fn write_packet<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + 'a>,
    > {
        Box::pin(self.write_next(data))
    }
}

struct SsUdpReader {
    sock: std::sync::Arc<tokio::net::UdpSocket>,
    kind: crate::crypto::SsCipherKind,
    key: Vec<u8>,
}

impl SsUdpReader {
    async fn read_next(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; 65535];
        let klen = self.kind.key_len();
        loop {
            let n = match self.sock.recv(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::ConnectionRefused {
                        continue;
                    }
                    return Err(e);
                }
            };
            if n < klen + 16 {
                continue;
            }
            let salt = &buf[..klen];
            let cipher = match crate::proto::stream::ss_derive_cipher(self.kind, &self.key, salt) {
                Ok(c) => c,
                Err(_) => continue,
            };
            let zeros = [0u8; 24];
            let pt = match cipher.open(&zeros[..self.kind.nonce_len()], &buf[klen..n]) {
                Ok(p) => p,
                Err(_) => continue,
            };
            let mut pos = 0usize;
            let addr_len = ss_addr_len(&pt, &mut pos);
            if addr_len.is_none() || pos + 2 > pt.len() {
                continue;
            }
            pos += 2;
            if pos > pt.len() {
                continue;
            }
            return Ok(Some(pt[pos..].to_vec()));
        }
    }
}

fn ss_addr_len(data: &[u8], pos: &mut usize) -> Option<()> {
    let atyp = *data.get(*pos)?;
    *pos += 1;
    match atyp {
        1 => *pos += 4,
        4 => *pos += 16,
        3 => {
            let l = *data.get(*pos)? as usize;
            *pos += 1 + l;
        }
        _ => return None,
    }
    Some(())
}

impl crate::app::PacketReader for SsUdpReader {
    fn read_packet<'a>(
        &'a mut self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<Option<Vec<u8>>>> + Send + 'a>,
    > {
        Box::pin(self.read_next())
    }
}

struct SsUdpWriter {
    sock: std::sync::Arc<tokio::net::UdpSocket>,
    kind: crate::crypto::SsCipherKind,
    key: Vec<u8>,
    target_hdr: Vec<u8>,
}

impl SsUdpWriter {
    async fn write_next(&mut self, data: &[u8]) -> std::io::Result<()> {
        let klen = self.kind.key_len();
        if klen + 16 + self.target_hdr.len() + data.len() > 65507 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "shadowsocks udp packet too large",
            ));
        }
        let salt = crate::proto::shadowsocks::random_salt(klen);
        let cipher = crate::proto::stream::ss_derive_cipher(self.kind, &self.key, &salt)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let mut plain = Vec::with_capacity(self.target_hdr.len() + data.len());
        plain.extend_from_slice(&self.target_hdr);
        plain.extend_from_slice(data);
        let zeros = [0u8; 24];
        let ct = cipher
            .seal(&zeros[..self.kind.nonce_len()], &plain)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let mut frame = Vec::with_capacity(klen + ct.len());
        frame.extend_from_slice(&salt);
        frame.extend_from_slice(&ct);
        self.sock.send(&frame).await?;
        Ok(())
    }
}

impl crate::app::PacketWriter for SsUdpWriter {
    fn write_packet<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + 'a>,
    > {
        Box::pin(self.write_next(data))
    }
}

async fn dial_shadowsocks_udp(
    cfg: &crate::proto::shadowsocks::ShadowsocksClientConfig,
    target: &Destination,
    env: &DialEnv,
) -> Result<
    (
        Box<dyn crate::app::PacketReader>,
        Box<dyn crate::app::PacketWriter>,
    ),
    String,
> {
    let resolver = env.resolver.as_deref();
    let local_ip = parse_send_through(env.send_through.as_deref())?;
    if let Some(method) = crate::proto::ss2022::Ss2022Method::from_str(&cfg.method) {
        let client = crate::proto::ss2022::Ss2022UdpClient::new(method, &cfg.password)?;
        let server = resolve_udp_target_with(&cfg.server, "AsIs", resolver).await?;
        let sock = udp_connect_opts(server, local_ip, env.sockopt.as_ref())?;
        let shared = std::sync::Arc::new(sock);
        let mut target_hdr = Vec::new();
        crate::proto::shadowsocks::write_ss_addr(&mut target_hdr, &target.address, target.port);
        return Ok((
            Box::new(Ss2022UdpReader {
                sock: shared.clone(),
                client: client.clone(),
            }),
            Box::new(Ss2022UdpWriter {
                sock: shared,
                client,
                target_hdr,
            }),
        ));
    }
    let kind = crate::crypto::SsCipherKind::from_str(&cfg.method)
        .ok_or_else(|| format!("unsupported shadowsocks cipher '{}'", cfg.method))?;
    let key = crate::crypto::ss_password_to_key(&cfg.password, kind.key_len());
    let server = resolve_udp_target_with(&cfg.server, "AsIs", resolver).await?;
    let sock = udp_connect_opts(server, local_ip, env.sockopt.as_ref())?;
    let shared = std::sync::Arc::new(sock);
    let mut target_hdr = Vec::new();
    crate::proto::shadowsocks::write_ss_addr(&mut target_hdr, &target.address, target.port);
    Ok((
        Box::new(SsUdpReader {
            sock: shared.clone(),
            kind,
            key: key.clone(),
        }),
        Box::new(SsUdpWriter {
            sock: shared,
            kind,
            key,
            target_hdr,
        }),
    ))
}

struct Ss2022UdpReader {
    sock: std::sync::Arc<tokio::net::UdpSocket>,
    client: std::sync::Arc<crate::proto::ss2022::Ss2022UdpClient>,
}

impl Ss2022UdpReader {
    async fn read_next(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; 65535];
        loop {
            let n = match self.sock.recv(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::ConnectionRefused {
                        continue;
                    }
                    return Err(e);
                }
            };
            if let Ok(payload) = self.client.decrypt(&buf[..n]) {
                return Ok(Some(payload));
            }
        }
    }
}

impl crate::app::PacketReader for Ss2022UdpReader {
    fn read_packet<'a>(
        &'a mut self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<Option<Vec<u8>>>> + Send + 'a>,
    > {
        Box::pin(self.read_next())
    }
}

struct Ss2022UdpWriter {
    sock: std::sync::Arc<tokio::net::UdpSocket>,
    client: std::sync::Arc<crate::proto::ss2022::Ss2022UdpClient>,
    target_hdr: Vec<u8>,
}

impl Ss2022UdpWriter {
    async fn write_next(&mut self, data: &[u8]) -> std::io::Result<()> {
        let frame = self
            .client
            .encrypt(&self.target_hdr, data)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        self.sock.send(&frame).await?;
        Ok(())
    }
}

impl crate::app::PacketWriter for Ss2022UdpWriter {
    fn write_packet<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + 'a>,
    > {
        Box::pin(self.write_next(data))
    }
}
