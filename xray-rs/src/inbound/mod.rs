pub mod dokodemo;
pub mod http;
pub mod socks;

use crate::app::{parse_stream_json, App};
use crate::config::InboundConfig;
use crate::crypto::SsCipherKind;
use crate::net::{parse_listen_ip, Address, Network};
use crate::proto::shadowsocks::ShadowsocksInbound;
use crate::proto::trojan::{sha224_key_hex, TrojanInbound};
use crate::proto::vless::{normalize_uuid, VlessInbound};
use crate::proto::vmess::VmessInbound;
use crate::proxy::{BoxedStream, StreamSpec};
use crate::users::{UserEntry, UserManager};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

#[cfg(target_os = "linux")]
fn inbound_addr_to_storage(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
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

#[cfg(target_os = "linux")]
fn bind_tcp_listener_raw(
    addr: SocketAddr,
    sockopt: Option<&crate::transport::SockoptSettings>,
) -> Result<TcpListener, String> {
    use std::os::fd::FromRawFd;
    let v6 = addr.is_ipv6();
    unsafe {
        let domain = if v6 { libc::AF_INET6 } else { libc::AF_INET };
        let fd = libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        );
        if fd < 0 {
            return Err(format!(
                "failed to create tcp socket for {addr}: {}",
                std::io::Error::last_os_error()
            ));
        }
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        if let Err(e) = crate::outbound::apply_inbound_sockopt_fd(
            fd,
            sockopt,
            if v6 { "tcp6" } else { "tcp4" },
            v6,
        ) {
            crate::log_info!(
                "failed to apply socket options to incoming connection: {}",
                e
            );
        }
        let (storage, len) = inbound_addr_to_storage(addr);
        if libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) < 0 {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("failed to listen on {addr}: {e}"));
        }
        if libc::listen(fd, 4096) < 0 {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("failed to listen on {addr}: {e}"));
        }
        let std_listener = std::net::TcpListener::from_raw_fd(fd);
        tokio::net::TcpListener::from_std(std_listener)
            .map_err(|e| format!("failed to register tcp listener {addr}: {e}"))
    }
}

async fn bind_tcp_listener(
    addr: SocketAddr,
    sockopt: Option<&crate::transport::SockoptSettings>,
) -> Result<TcpListener, String> {
    #[cfg(target_os = "linux")]
    {
        return bind_tcp_listener_raw(addr, sockopt);
    }
    #[cfg(not(target_os = "linux"))]
    TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to listen on {addr}: {e}"))
}

#[cfg(target_os = "linux")]
fn bind_udp_socket_raw(
    addr: SocketAddr,
    sockopt: &crate::transport::SockoptSettings,
) -> Result<tokio::net::UdpSocket, String> {
    use std::os::fd::FromRawFd;
    let v6 = addr.is_ipv6();
    unsafe {
        let domain = if v6 { libc::AF_INET6 } else { libc::AF_INET };
        let fd = libc::socket(
            domain,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        );
        if fd < 0 {
            return Err(format!(
                "failed to create udp socket for {addr}: {}",
                std::io::Error::last_os_error()
            ));
        }
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        if let Err(e) = crate::outbound::apply_inbound_sockopt_fd(
            fd,
            Some(sockopt),
            if v6 { "udp6" } else { "udp4" },
            v6,
        ) {
            crate::log_info!(
                "failed to apply socket options to incoming connection: {}",
                e
            );
        }
        let (storage, len) = inbound_addr_to_storage(addr);
        if libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) < 0 {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("failed to listen on {addr}: {e}"));
        }
        let std_sock = std::net::UdpSocket::from_raw_fd(fd);
        tokio::net::UdpSocket::from_std(std_sock)
            .map_err(|e| format!("failed to register udp socket {addr}: {e}"))
    }
}

async fn bind_udp_socket(
    addr: SocketAddr,
    sockopt: Option<&crate::transport::SockoptSettings>,
) -> Result<Arc<tokio::net::UdpSocket>, String> {
    #[cfg(target_os = "linux")]
    if let Some(so) = sockopt {
        return Ok(Arc::new(bind_udp_socket_raw(addr, so)?));
    }
    Ok(Arc::new(
        tokio::net::UdpSocket::bind(addr)
            .await
            .map_err(|e| format!("failed to listen on {addr}: {e}"))?,
    ))
}


#[derive(Clone, Debug)]
pub struct SocksInbound {
    pub accounts: HashMap<String, String>,
    pub auth: String,
    pub mixed: bool,
    pub udp_enabled: bool,
    pub user_level: u32,
}

#[derive(Clone, Debug)]
pub struct HttpInbound {
    pub accounts: HashMap<String, String>,
    pub allow_transparent: bool,
    pub user_level: u32,
}

#[derive(Clone, Debug)]
pub struct DokodemoInbound {
    pub rewrite_address: Option<Address>,
    pub rewrite_port: Option<u16>,
    pub allowed_networks: Vec<Network>,
    pub port_map: HashMap<String, String>,
    pub user_level: u32,
    pub follow_redirect: bool,
}

#[derive(Clone)]
pub enum InboundProtocol {
    Socks(SocksInbound),
    Http(HttpInbound),
    Dokodemo(DokodemoInbound),
    Vless(VlessInbound),
    Trojan(TrojanInbound),
    Shadowsocks(ShadowsocksInbound),
    Vmess(VmessInbound),
}

#[derive(Clone)]
pub struct InboundSpec {
    pub tag: String,
    pub listen: IpAddr,
    pub listen_unix: Option<String>,
    pub ports: Vec<u16>,
    pub stream: StreamSpec,
    pub protocol: InboundProtocol,
    pub protocol_name: String,
    pub sniffing: crate::sniff::SniffingConfig,
}

async fn process_accepted_connection(
    app: Arc<App>,
    spec: Arc<InboundSpec>,
    prepared: Arc<crate::transport::PreparedInbound>,
    xhttp_hub: Option<Arc<crate::xhttp::XhttpHub>>,
    base: BoxedStream,
    peer: SocketAddr,
    local_addr: SocketAddr,
    orig_dst: Option<SocketAddr>,
) {
    let (conn_id, cancel, _guard) = app.register_connection(&spec.tag);
    let base: BoxedStream = Box::new(crate::proxy::CancelableStream::new(base, cancel));
    crate::app::ACTIVE_CONN_ID
        .scope(conn_id, async move {
    let handshake_timeout = app.policy.user_policy(0).handshake;
    let (stream, tls_info) = if prepared.contains_reality() {
        match crate::transport::accept_inbound(&prepared, base, peer, local_addr).await {
            Ok(v) => v,
            Err(e) => {
                crate::log_debug!(
                    "inbound {} transport handshake from {} failed: {}",
                    spec.tag,
                    peer,
                    e
                );
                return;
            }
        }
    } else {
        match tokio::time::timeout(
            handshake_timeout,
            crate::transport::accept_inbound(&prepared, base, peer, local_addr),
        )
        .await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                crate::log_debug!(
                    "inbound {} transport handshake from {} failed: {}",
                    spec.tag,
                    peer,
                    e
                );
                return;
            }
            Err(_) => {
                crate::log_debug!(
                    "inbound {} transport handshake from {} timed out",
                    spec.tag,
                    peer
                );
                return;
            }
        }
    };
    let effective_peer = tls_info
        .as_ref()
        .and_then(|i| i.peer_override)
        .unwrap_or(peer);
    if spec.stream.network == "splithttp" {
        if let Some(hub) = xhttp_hub {
            let alpn = tls_info.and_then(|i| i.alpn);
            if let Err(e) = crate::xhttp::serve_xhttp_inbound(
                app.clone(),
                spec.clone(),
                hub,
                stream,
                effective_peer,
                local_addr,
                alpn,
            )
            .await
            {
                crate::log_debug!("inbound {} xhttp from {} ended: {}", spec.tag, peer, e);
            }
        }
        return;
    }
    if spec.stream.network == "grpc" {
        if let Err(e) =
            crate::transport::serve_grpc_inbound(
                app.clone(),
                spec.clone(),
                stream,
                effective_peer,
                local_addr,
            )
            .await
        {
            crate::log_debug!("inbound {} grpc from {} ended: {}", spec.tag, peer, e);
        }
        return;
    }
    let protocol_name = spec.protocol_name.clone();
    let result = dispatch_inbound(
        app.clone(),
        spec.clone(),
        stream,
        effective_peer,
        local_addr,
        tls_info,
        orig_dst,
    )
    .await;
    if let Err(e) = result {
        crate::log_debug!(
            "connection from {} on inbound {} ({}) ended: {}",
            effective_peer,
            spec.tag,
            protocol_name,
            e
        );
    }
        })
        .await;
}

pub async fn start_inbound(
    app: &Arc<App>,
    spec: Arc<InboundSpec>,
) -> Result<Vec<JoinHandle<()>>, String> {
    let prepared = Arc::new(crate::transport::prepare_inbound(&spec.stream)?);
    if let Some(unix_path) = &spec.listen_unix {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if unix_path.starts_with('@') {
                return Err(format!(
                    "abstract unix socket listen '{}' is not supported yet",
                    unix_path
                ));
            }
            let bind_path = unix_path.as_str();
            if let Ok(meta) = std::fs::metadata(bind_path) {
                if meta.file_type().is_socket() {
                    let _ = std::fs::remove_file(bind_path);
                }
            }
            let listener = tokio::net::UnixListener::bind(bind_path)
                .map_err(|e| format!("failed to listen on unix socket {}: {}", bind_path, e))?;
            crate::log_info!("inbound {} listening on unix socket {}", spec.tag, bind_path);
            let app = app.clone();
            let spec = spec.clone();
            let prepared = prepared.clone();
            let handles = vec![tokio::spawn(async move {
                let peer = SocketAddr::from(([0, 0, 0, 0], 0));
                loop {
                    match listener.accept().await {
                        Ok((stream, _addr)) => {
                            let app = app.clone();
                            let spec = spec.clone();
                            let prepared = prepared.clone();
                            tokio::spawn(async move {
                                process_accepted_connection(
                                    app,
                                    spec,
                                    prepared,
                                    None,
                                    Box::new(stream),
                                    peer,
                                    peer,
                                    None,
                                )
                                .await;
                            });
                        }
                        Err(e) => {
                            crate::log_warning!("failed to accept unix connection: {}", e);
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                    }
                }
            })];
            return Ok(handles);
        }
        #[cfg(not(unix))]
        {
            return Err(format!(
                "unix socket listen '{}' is not supported on this platform",
                unix_path
            ));
        }
    }
    if spec.stream.network == "mkcp" {
        let mut handles = Vec::new();
        let ports = spec.ports.clone();
        for port in &ports {
            let addr = SocketAddr::new(spec.listen, *port);
            let sock = match bind_udp_socket(addr, spec.stream.sockopt.as_ref()).await {
                Ok(s) => s,
                Err(e) => return Err(format!("failed to listen kcp udp on {addr}: {e}")),
            };
            let app2 = app.clone();
            let spec2 = spec.clone();
            let prepared2 = prepared.clone();
            let tag2 = spec.tag.clone();
            handles.push(tokio::spawn(async move {
                if let Err(e) =
                    crate::kcp::serve_inbound(app2, spec2, prepared2, sock).await
                {
                    crate::log_error!("inbound {} kcp stopped: {}", tag2, e);
                }
            }));
        }
        return Ok(handles);
    }
    let xhttp_hub = if spec.stream.network == "splithttp" {
        Some(Arc::new(crate::xhttp::XhttpHub::new(
            spec.stream.xhttp.clone().unwrap_or_default(),
        )))
    } else {
        None
    };
    let mut listeners = Vec::new();
    for port in &spec.ports {
        if matches!(spec.protocol, InboundProtocol::Dokodemo(_))
            && spec
                .ports
                .len()
                > 0
            && *port == 0
        {
            continue;
        }
        let addr = SocketAddr::new(spec.listen, *port);
        let listener =
            bind_tcp_listener(addr, spec.stream.sockopt.as_ref()).await?;
        listeners.push(listener);
    }
    let mut handles = Vec::new();
    for listener in listeners {
        let app = app.clone();
        let spec = spec.clone();
        let prepared = prepared.clone();
        let xhttp_hub = xhttp_hub.clone();
        let listen_addr = listener.local_addr().ok();
        handles.push(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((tcp_stream, peer)) => {
                        let _ = tcp_stream.set_nodelay(true);
                        crate::proxy::tune_tcp_socket(&tcp_stream);
                        let local_addr = tcp_stream.local_addr().unwrap_or(peer);
                        let orig_dst = match &spec.protocol {
                            InboundProtocol::Dokodemo(cfg) if cfg.follow_redirect => {
                                let tproxy_mode = spec
                                    .stream
                                    .sockopt
                                    .as_ref()
                                    .map(|s| s.tproxy.as_str())
                                    .unwrap_or("");
                                crate::inbound::dokodemo::original_dst(
                                    &tcp_stream,
                                    tproxy_mode,
                                )
                            }
                            _ => None,
                        };
                        if let (Some(dst), Some(la)) = (orig_dst, listen_addr) {
                            let is_loopback = if la.ip().is_unspecified() {
                                dst.port() == la.port()
                                    && crate::inbound::dokodemo::is_local_ip(dst.ip())
                            } else {
                                la.ip() == dst.ip() && la.port() == dst.port()
                            };
                            if is_loopback {
                                crate::log_error!("loopback connection detected");
                                continue;
                            }
                        }
                        let app = app.clone();
                        let spec = spec.clone();
                        let prepared = prepared.clone();
                        let xhttp_hub = xhttp_hub.clone();
                        tokio::spawn(async move {
                            process_accepted_connection(
                                app,
                                spec,
                                prepared,
                                xhttp_hub,
                                Box::new(tcp_stream),
                                peer,
                                local_addr,
                                orig_dst,
                            )
                            .await;
                        });
                    }
                    Err(e) => {
                        crate::log_warning!("failed to accept connection: {}", e);
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        }));
    }
    if spec.listen_unix.is_none()
        && spec.stream.security == "none"
        && matches!(spec.stream.network.as_str(), "tcp" | "raw" | "")
    {
        if let InboundProtocol::Shadowsocks(cfg) = &spec.protocol {
            if cfg.udp_enabled {
                for port in &spec.ports {
                    let addr = SocketAddr::new(spec.listen, *port);
                    let sock = bind_udp_socket(addr, spec.stream.sockopt.as_ref()).await?;
                    let app2 = app.clone();
                    let tag = spec.tag.clone();
                    let cfg2 = cfg.clone();
                    handles.push(tokio::spawn(async move {
                        if let Err(e) =
                            crate::proto::shadowsocks::serve_udp(app2, &tag, cfg2, sock).await
                        {
                            crate::log_error!("inbound {} udp stopped: {}", tag, e);
                        }
                    }));
                }
            }
        } else if let InboundProtocol::Dokodemo(cfg) = &spec.protocol {
            if cfg.allowed_networks.contains(&Network::Udp) {
                for port in &spec.ports {
                    let addr = SocketAddr::new(spec.listen, *port);
                    let sock = bind_udp_socket(addr, spec.stream.sockopt.as_ref()).await?;
                    let app2 = app.clone();
                    let tag = spec.tag.clone();
                    let cfg2 = cfg.clone();
                    let mark = spec.stream.sockopt.as_ref().and_then(|s| s.mark);
                    handles.push(tokio::spawn(async move {
                        if let Err(e) =
                            crate::inbound::dokodemo::serve_udp(app2, &tag, &cfg2, sock, mark).await
                        {
                            crate::log_error!("inbound {} udp stopped: {}", tag, e);
                        }
                    }));
                }
            }
        }
    }
    Ok(handles)
}

pub(crate) async fn dispatch_inbound(
    app: Arc<App>,
    spec: Arc<InboundSpec>,
    stream: BoxedStream,
    peer: SocketAddr,
    local_addr: SocketAddr,
    tls_info: Option<crate::transport::TlsInfo>,
    orig_dst: Option<SocketAddr>,
) -> Result<(), String> {
    match &spec.protocol {
        InboundProtocol::Socks(cfg) => {
            socks::handle(app, &spec.tag, cfg, stream, peer, local_addr).await
        }
        InboundProtocol::Http(cfg) => {
            http::handle(app, &spec.tag, cfg, stream, peer, local_addr).await
        }
        InboundProtocol::Dokodemo(cfg) => {
            dokodemo::handle(
                app,
                &spec.tag,
                cfg,
                stream,
                peer,
                local_addr,
                tls_info.as_ref(),
                orig_dst,
            )
            .await
        }
        InboundProtocol::Vless(cfg) => {
            crate::proto::vless::handle_inbound(
                app,
                &spec.tag,
                cfg,
                stream,
                peer,
                tls_info.as_ref(),
                local_addr,
            )
            .await
        }
        InboundProtocol::Trojan(cfg) => {
            crate::proto::trojan::handle_inbound(
                app,
                &spec.tag,
                cfg,
                stream,
                peer,
                tls_info.as_ref(),
                local_addr,
            )
            .await
        }
        InboundProtocol::Shadowsocks(cfg) => {
            crate::proto::shadowsocks::handle_inbound(
                app,
                &spec.tag,
                cfg,
                stream,
                peer,
                local_addr,
            )
            .await
        }
        InboundProtocol::Vmess(cfg) => {
            crate::proto::vmess::handle_inbound(
                app,
                &spec.tag,
                cfg,
                stream,
                peer,
                local_addr,
            )
            .await
        }
    }
}

fn accounts_from(settings: &serde_json::Value) -> HashMap<String, String> {
    let mut accounts = HashMap::new();
    let list = settings
        .get("users")
        .or_else(|| settings.get("accounts"))
        .and_then(|v| v.as_array());
    if let Some(list) = list {
        for u in list {
            let user = u
                .get("user")
                .or_else(|| u.get("username"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let pass = u
                .get("pass")
                .or_else(|| u.get("password"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !user.is_empty() {
                accounts.insert(user.to_string(), pass.to_string());
            }
        }
    }
    accounts
}

fn parse_level(item: &serde_json::Value) -> u32 {
    item.get("level")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32
}

fn parse_email(item: &serde_json::Value) -> String {
    item.get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

fn parse_vless_inbound(
    tag: &str,
    settings: &serde_json::Value,
    protocol_name: String,
    listen: IpAddr,
    ports: Vec<u16>,
    stream: StreamSpec,
) -> Result<InboundSpec, String> {
    let decryption = settings
        .get("decryption")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let enc = crate::proto::vless_encryption::parse_server_decryption(&decryption)?;
    if enc.is_some() && settings.get("fallbacks").is_some() {
        return Err("VLESS settings: \"fallbacks\" can not be used together with \"decryption\"".to_string());
    }
    let default_flow = settings
        .get("flow")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    match default_flow.as_str() {
        "" | "xtls-rprx-vision" => {}
        other => {
            return Err(format!(
                "VLESS \"settings.flow\" doesn't support \"{other}\" in this version"
            ))
        }
    }
    let top_testseed = crate::app::parse_vless_testseed(settings.get("testseed"))?;
    let mut users = Vec::new();
    let list = settings
        .get("clients")
        .or_else(|| settings.get("users"))
        .and_then(|v| v.as_array());
    if let Some(list) = list {
        for item in list {
            let id_raw = item
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("VLESS inbound {tag}: user missing id"))?;
            let id = normalize_uuid(id_raw)?;
            let flow = item
                .get("flow")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| default_flow.clone());
            match flow.as_str() {
                "" | "xtls-rprx-vision" => {}
                other => {
                    return Err(format!(
                        "VLESS users: \"flow\" doesn't support \"{other}\" in this version"
                    ))
                }
            }
            if let Some(enc) = item.get("encryption").and_then(|v| v.as_str()) {
                if !enc.is_empty() {
                    return Err(
                        "VLESS users: \"encryption\" should not be in inbound settings".to_string(),
                    );
                }
            }
            let mut testseed = crate::app::parse_vless_testseed(item.get("testseed"))?;
            if testseed.len() < 4 {
                testseed = top_testseed.clone();
            }
            let testpre = item.get("testpre").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let reverse = match item.get("reverse") {
                Some(rv) if !rv.is_null() => {
                    let tag = rv
                        .get("tag")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if tag.is_empty() {
                        return Err(
                            "VLESS users: \"tag\" can't be empty for \"reverse\"".to_string()
                        );
                    }
                    if rv.get("sniffing").map(|v| !v.is_null()).unwrap_or(false) {
                        return Err(
                            "VLESS users: inbound's \"reverse\" can't have \"sniffing\""
                                .to_string(),
                        );
                    }
                    Some(crate::users::VlessReverseConfig {
                        tag,
                        sniffing: None,
                    })
                }
                _ => None,
            };
            users.push(UserEntry {
                email: parse_email(item),
                level: parse_level(item),
                id,
                password: String::new(),
                flow,
                cipher: String::new(),
                testpre,
                testseed,
                reverse,
                raw_account: None,
            });
        }
    }
    Ok(InboundSpec {
        tag: tag.to_string(),
        listen,
        listen_unix: None,
        ports,
        stream,
        protocol: InboundProtocol::Vless(VlessInbound {
            users: Arc::new(UserManager::new(users)),
            decryption,
            enc,
            fallbacks: crate::fallback::parse_fallbacks(settings),
        }),
        protocol_name,
        sniffing: crate::sniff::SniffingConfig::default(),
    })
}

fn parse_trojan_inbound(
    tag: &str,
    settings: &serde_json::Value,
    protocol_name: String,
    listen: IpAddr,
    ports: Vec<u16>,
    stream: StreamSpec,
) -> Result<InboundSpec, String> {
    let mut users = Vec::new();
    let list = settings
        .get("clients")
        .or_else(|| settings.get("users"))
        .and_then(|v| v.as_array());
    if let Some(list) = list {
        for item in list {
            let password = item
                .get("password")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("Trojan inbound {tag}: user missing password"))?;
            if password.is_empty() {
                return Err(format!("Trojan inbound {tag}: empty password"));
            }
            if let Some(flow) = item.get("flow").and_then(|v| v.as_str()) {
                if !flow.is_empty() {
                    return Err("Flow for Trojan has been removed".to_string());
                }
            }
            users.push(UserEntry {
                email: parse_email(item),
                level: parse_level(item),
                id: sha224_key_hex(password),
                password: password.to_string(),
                flow: String::new(),
                cipher: String::new(),
                testpre: 0,
                testseed: Vec::new(),
                reverse: None,
                raw_account: None,
            });
        }
    }
    Ok(InboundSpec {
        tag: tag.to_string(),
        listen,
        listen_unix: None,
        ports,
        stream,
        protocol: InboundProtocol::Trojan(TrojanInbound {
            users: Arc::new(UserManager::new(users)),
            fallbacks: crate::fallback::parse_fallbacks(settings),
        }),
        protocol_name,
        sniffing: crate::sniff::SniffingConfig::default(),
    })
}

fn validate_ss_method(tag: &str, method: &str) -> Result<(), String> {
    if crate::proto::ss2022::Ss2022Method::from_str(method).is_some() {
        return Ok(());
    }
    if SsCipherKind::from_str(method).is_none() {
        let lower = method.to_ascii_lowercase();
        if lower.starts_with("blake3-") || lower.contains("2022") {
            return Err(format!(
                "Shadowsocks 2022 method '{method}' (inbound {tag}) is not implemented yet"
            ));
        }
        return Err(format!(
            "Shadowsocks inbound {tag}: unsupported cipher method: {method}"
        ));
    }
    Ok(())
}

fn parse_shadowsocks_inbound(
    tag: &str,
    settings: &serde_json::Value,
    protocol_name: String,
    listen: IpAddr,
    ports: Vec<u16>,
    stream: StreamSpec,
) -> Result<InboundSpec, String> {
    let mut users = Vec::new();
    let mut server_psk: Option<String> = None;
    let relay: Option<Arc<crate::proto::shadowsocks::Ss2022RelayServer>> = None;
    let list = settings
        .get("clients")
        .or_else(|| settings.get("users"))
        .and_then(|v| v.as_array());
    let top_method = settings
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let top_is_2022 = crate::proto::ss2022::Ss2022Method::from_str(top_method).is_some();
    let relay_mode = top_is_2022
        && list.map(|l| {
            !l.is_empty()
                && l[0]
                    .get("address")
                    .and_then(|v| v.as_str())
                    .map(|s| !s.is_empty())
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    if relay_mode {
        let method = crate::proto::ss2022::Ss2022Method::from_str(top_method).unwrap();
        let key = settings
            .get("password")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if key.is_empty() {
            return Err(format!(
                "Shadowsocks 2022 relay inbound {tag}: server key is not specified"
            ));
        }
        let mut dests = Vec::new();
        for item in list.unwrap() {
            let password = item
                .get("password")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if password.is_empty() {
                return Err(format!(
                    "Shadowsocks 2022 relay inbound {tag}: destination missing key"
                ));
            }
            let addr = item
                .get("address")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    format!("Shadowsocks 2022 relay inbound {tag}: all destinations must have address")
                })?;
            let port = item.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
            if port == 0 || port > 65535 {
                return Err(format!(
                    "Shadowsocks 2022 relay inbound {tag}: destination missing or invalid port"
                ));
            }
            dests.push((
                password.to_string(),
                crate::net::Destination::new(crate::net::Address::parse(addr), port as u16),
                parse_email(item),
                parse_level(item),
            ));
        }
        let r = crate::proto::shadowsocks::Ss2022RelayServer::new(method, key, dests)?;
        let mut udp_enabled = settings
            .get("udp")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if let Some(v) = settings.get("network") {
            if let Ok(ll) = crate::config::parse_string_list(v) {
                for item in ll {
                    if item
                        .split(',')
                        .any(|p| p.trim().eq_ignore_ascii_case("udp"))
                    {
                        udp_enabled = true;
                    }
                }
            }
        }
        return Ok(InboundSpec {
            tag: tag.to_string(),
            listen,
            listen_unix: None,
            ports,
            stream,
            protocol: InboundProtocol::Shadowsocks(ShadowsocksInbound {
                users: Arc::new(UserManager::new(users)),
                udp_enabled,
                server_psk: None,
                relay: Some(Arc::new(r)),
            }),
            protocol_name,
            sniffing: crate::sniff::SniffingConfig::default(),
        });
    }
    if let Some(list) = list {
        if list.is_empty() {
            let method = settings
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let password = settings
                .get("password")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if password.is_empty() {
                return Err(format!("Shadowsocks password is not specified (inbound {tag})"));
            }
            validate_ss_method(tag, method)?;
            users.push(UserEntry {
                email: settings
                    .get("email")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                level: parse_level(settings),
                id: password.to_string(),
                password: password.to_string(),
                flow: String::new(),
                cipher: method.to_string(),
                testpre: 0,
                testseed: Vec::new(),
                reverse: None,
                raw_account: None,
            });
        } else {
            let top_method = settings
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let top_is_2022 = crate::proto::ss2022::Ss2022Method::from_str(top_method).is_some();
            if top_is_2022 {
                validate_ss_method(tag, top_method)?;
                let key = settings
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if key.is_empty() {
                    return Err(format!(
                        "Shadowsocks 2022 multi-user inbound {tag}: server key is not specified"
                    ));
                }
                crate::proto::ss2022::parse_psk_list(
                    key,
                    crate::proto::ss2022::Ss2022Method::from_str(top_method)
                        .unwrap()
                        .key_len(),
                )?;
                server_psk = Some(key.to_string());
                for item in list {
                    let password = item
                        .get("password")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if password.is_empty() {
                        return Err(format!(
                            "Shadowsocks 2022 multi-user inbound {tag}: user missing password"
                        ));
                    }
                    users.push(UserEntry {
                        email: parse_email(item),
                        level: parse_level(item),
                        id: password.to_string(),
                        password: password.to_string(),
                        flow: String::new(),
                        cipher: top_method.to_string(),
                        testpre: 0,
                testseed: Vec::new(),
                reverse: None,
                raw_account: None,
                    });
                }
            } else {
                for item in list {
                    let method = item
                        .get("method")
                        .and_then(|v| v.as_str())
                        .or_else(|| settings.get("method").and_then(|v| v.as_str()))
                        .ok_or_else(|| format!("Shadowsocks inbound {tag}: user missing method"))?;
                    let password = item
                        .get("password")
                        .and_then(|v| v.as_str())
                        .or_else(|| settings.get("password").and_then(|v| v.as_str()))
                        .unwrap_or("");
                    if password.is_empty() {
                        return Err(format!("Shadowsocks password is not specified (inbound {tag})"));
                    }
                    validate_ss_method(tag, method)?;
                    users.push(UserEntry {
                        email: parse_email(item),
                        level: parse_level(item),
                        id: password.to_string(),
                        password: password.to_string(),
                        flow: String::new(),
                        cipher: method.to_string(),
                        testpre: 0,
                testseed: Vec::new(),
                reverse: None,
                raw_account: None,
                    });
                }
            }
        }
    } else {
        let method = settings
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let password = settings
            .get("password")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if password.is_empty() {
            return Err(format!("Shadowsocks password is not specified (inbound {tag})"));
        }
        validate_ss_method(tag, method)?;
        users.push(UserEntry {
            email: settings
                .get("email")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            level: parse_level(settings),
            id: password.to_string(),
            password: password.to_string(),
            flow: String::new(),
            cipher: method.to_string(),
            testpre: 0,
                testseed: Vec::new(),
                reverse: None,
                raw_account: None,
        });
    }
    let mut udp_enabled = settings
        .get("udp")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if let Some(v) = settings.get("network") {
        if let Ok(list) = crate::config::parse_string_list(v) {
            for item in list {
                if item
                    .split(',')
                    .any(|p| p.trim().eq_ignore_ascii_case("udp"))
                {
                    udp_enabled = true;
                }
            }
        }
    }
    Ok(InboundSpec {
        tag: tag.to_string(),
        listen,
        listen_unix: None,
        ports,
        stream,
        protocol: InboundProtocol::Shadowsocks(ShadowsocksInbound {
            users: Arc::new(UserManager::new(users)),
            udp_enabled,
            server_psk,
            relay,
        }),
        protocol_name,
        sniffing: crate::sniff::SniffingConfig::default(),
    })
}

fn parse_vmess_inbound(
    tag: &str,
    settings: &serde_json::Value,
    protocol_name: String,
    listen: IpAddr,
    ports: Vec<u16>,
    stream: StreamSpec,
) -> Result<InboundSpec, String> {
    let mut users = Vec::new();
    let list = settings
        .get("clients")
        .or_else(|| settings.get("users"))
        .and_then(|v| v.as_array());
    if let Some(list) = list {
        for item in list {
            let id_raw = item
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("VMess inbound {tag}: user missing id"))?;
            let id = normalize_uuid(id_raw)?;
            users.push(UserEntry {
                email: parse_email(item),
                level: parse_level(item),
                id,
                password: String::new(),
                flow: String::new(),
                cipher: item
                    .get("security")
                    .and_then(|v| v.as_str())
                    .unwrap_or("auto")
                    .to_string(),
                testpre: 0,
                testseed: Vec::new(),
                reverse: None,
                raw_account: None,
            });
        }
    }
    Ok(InboundSpec {
        tag: tag.to_string(),
        listen,
        listen_unix: None,
        ports,
        stream,
        protocol: InboundProtocol::Vmess(VmessInbound::new(Arc::new(UserManager::new(users)))),
        protocol_name,
        sniffing: crate::sniff::SniffingConfig::default(),
    })
}

pub fn parse_inbound_json(cfg: &InboundConfig) -> Result<InboundSpec, String> {
    let raw_listen = cfg.listen_ip_string();
    let (listen, listen_unix) = match raw_listen {
        Some(ref s) if s.starts_with('/') || s.starts_with('@') => {
            (parse_listen_ip("0.0.0.0")?, Some(s.clone()))
        }
        Some(s) => (parse_listen_ip(&s)?, None),
        None => (parse_listen_ip("0.0.0.0")?, None),
    };
    let ports = cfg.ports();
    if ports.is_empty() && listen_unix.is_none() {
        return Err(format!(
            "inbound {} ({}) has no valid port",
            cfg.tag, cfg.protocol
        ));
    }
    let stream = parse_stream_json(&cfg.stream_settings)?;
    let settings = &cfg.settings;
    let protocol_name = cfg.protocol.to_ascii_lowercase();
    let sniffing = crate::sniff::SniffingConfig::parse_json(&cfg.sniffing)?;
    if protocol_name == "vless" {
        let mut spec = parse_vless_inbound(&cfg.tag, settings, protocol_name, listen, ports, stream)?;
        spec.sniffing = sniffing;
        spec.listen_unix = listen_unix.clone();
        return Ok(spec);
    }
    if protocol_name == "trojan" {
        let mut spec = parse_trojan_inbound(&cfg.tag, settings, protocol_name, listen, ports, stream)?;
        spec.sniffing = sniffing;
        spec.listen_unix = listen_unix.clone();
        return Ok(spec);
    }
    if protocol_name == "shadowsocks" || protocol_name == "ss" {
        let mut spec = parse_shadowsocks_inbound(&cfg.tag, settings, protocol_name, listen, ports, stream)?;
        spec.sniffing = sniffing;
        spec.listen_unix = listen_unix.clone();
        return Ok(spec);
    }
    if protocol_name == "vmess" {
        let mut spec = parse_vmess_inbound(&cfg.tag, settings, protocol_name, listen, ports, stream)?;
        spec.sniffing = sniffing;
        spec.listen_unix = listen_unix.clone();
        return Ok(spec);
    }
    let protocol = match protocol_name.as_str() {
        "socks" | "mixed" => {
            let accounts = accounts_from(settings);
            let auth = settings
                .get("auth")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if auth == "password" && accounts.is_empty() {
                return Err(format!(
                    "inbound {}: socks auth=password requires users",
                    cfg.tag
                ));
            }
            InboundProtocol::Socks(SocksInbound {
                accounts,
                auth,
                mixed: protocol_name == "mixed",
                udp_enabled: settings.get("udp").and_then(|v| v.as_bool()).unwrap_or(false),
                user_level: settings
                    .get("userLevel")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32,
            })
        }
        "http" => InboundProtocol::Http(HttpInbound {
            accounts: accounts_from(settings),
            allow_transparent: settings
                .get("allowTransparent")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            user_level: settings
                .get("userLevel")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32,
        }),
        "dokodemo-door" | "tunnel" => {
            let rewrite_address = settings
                .get("rewriteAddress")
                .or_else(|| settings.get("address"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(Address::parse);
            let rewrite_port = settings
                .get("rewritePort")
                .or_else(|| settings.get("port"))
                .and_then(|v| v.as_u64())
                .filter(|p| *p > 0 && *p <= 65535)
                .map(|p| p as u16);
            let mut allowed_networks = Vec::new();
            for key in ["network", "allowedNetwork"] {
                if let Some(v) = settings.get(key) {
                    if let Ok(list) = crate::config::parse_string_list(v) {
                        for item in list {
                            for part in item.split(',').map(|x| x.trim().to_ascii_lowercase()) {
                                match part.as_str() {
                                    "tcp" => allowed_networks.push(Network::Tcp),
                                    "udp" => allowed_networks.push(Network::Udp),
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
            if allowed_networks.is_empty() {
                allowed_networks = vec![Network::Tcp];
            }
            let mut port_map = HashMap::new();
            if let Some(map) = settings.get("portMap").and_then(|v| v.as_object()) {
                for (k, v) in map {
                    if let Some(s) = v.as_str() {
                        port_map.insert(k.clone(), s.to_string());
                    }
                }
            }
            InboundProtocol::Dokodemo(DokodemoInbound {
                rewrite_address,
                rewrite_port,
                allowed_networks,
                port_map,
                user_level: settings
                    .get("userLevel")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32,
                follow_redirect: settings
                    .get("followRedirect")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            })
        }
        other => {
            return Err(format!(
                "unsupported inbound protocol '{other}' in this phase (supported: socks, mixed, http, dokodemo-door, vless, trojan, shadowsocks)"
            ))
        }
    };
    Ok(InboundSpec {
        tag: cfg.tag.clone(),
        listen,
        listen_unix,
        ports,
        stream,
        protocol,
        protocol_name,
        sniffing,
    })
}
