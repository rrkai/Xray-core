use crate::app::App;
use crate::inbound::DokodemoInbound;
use crate::net::{Destination, Network};
use crate::proxy::BoxedStream;
use std::net::SocketAddr;
use std::sync::Arc;

#[cfg(target_os = "linux")]
pub fn original_dst(stream: &tokio::net::TcpStream, tproxy_mode: &str) -> Option<SocketAddr> {
    use std::ffi::c_void;
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn getsockopt(
            sockfd: i32,
            level: i32,
            optname: i32,
            optval: *mut c_void,
            optlen: *mut u32,
        ) -> i32;
    }
    let local = stream.local_addr().ok()?;
    if tproxy_mode == "tproxy" {
        return Some(local);
    }
    let is_v6 = local.is_ipv6();
    let mut buf = [0u8; 28];
    let mut len: u32 = if is_v6 { 28 } else { 16 };
    let level = if is_v6 { 41 } else { 0 };
    let rc = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            level,
            80,
            buf.as_mut_ptr() as *mut c_void,
            &mut len,
        )
    };
    if rc != 0 || len < 8 {
        return None;
    }
    let family = u16::from_ne_bytes([buf[0], buf[1]]);
    let port = u16::from_be_bytes([buf[2], buf[3]]);
    if port == 0 {
        return None;
    }
    if family == 2 && len >= 8 {
        let ip = std::net::Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
        Some(SocketAddr::new(std::net::IpAddr::V4(ip), port))
    } else if family == 10 && len >= 24 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&buf[8..24]);
        let ip = std::net::Ipv6Addr::from(octets);
        Some(SocketAddr::new(std::net::IpAddr::V6(ip), port))
    } else {
        None
    }
}

#[cfg(not(target_os = "linux"))]
pub fn original_dst(_stream: &tokio::net::TcpStream, _tproxy_mode: &str) -> Option<SocketAddr> {
    None
}

#[cfg(target_os = "linux")]
pub fn is_local_ip(ip: std::net::IpAddr) -> bool {
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return false;
        }
        let mut cur = ifap;
        let mut found = false;
        while !cur.is_null() {
            let addr = (*cur).ifa_addr;
            if !addr.is_null() {
                match (*addr).sa_family as i32 {
                    libc::AF_INET => {
                        let sin = &*(addr as *const libc::sockaddr_in);
                        let candidate = std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                            u32::from_be(sin.sin_addr.s_addr),
                        ));
                        if candidate == ip {
                            found = true;
                            break;
                        }
                    }
                    libc::AF_INET6 => {
                        let sin6 = &*(addr as *const libc::sockaddr_in6);
                        let candidate =
                            std::net::IpAddr::V6(std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr));
                        if candidate == ip {
                            found = true;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            cur = (*cur).ifa_next;
        }
        libc::freeifaddrs(ifap);
        found
    }
}

#[cfg(not(target_os = "linux"))]
pub fn is_local_ip(_ip: std::net::IpAddr) -> bool {
    false
}

#[cfg(target_os = "linux")]
mod udp_orig {
    use std::ffi::c_void;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::unix::io::AsRawFd;

    #[repr(C)]
    struct IoVec {
        base: *mut c_void,
        len: usize,
    }

    #[repr(C)]
    struct MsgHdr {
        name: *mut c_void,
        namelen: u32,
        _pad1: u32,
        iov: *mut IoVec,
        iovlen: usize,
        control: *mut c_void,
        controllen: usize,
        flags: i32,
        _pad2: i32,
    }

    extern "C" {
        fn setsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *const c_void,
            optlen: u32,
        ) -> i32;
        fn recvmsg(fd: i32, msg: *mut MsgHdr, flags: i32) -> isize;
    }

    fn parse_sockaddr(bytes: &[u8]) -> Option<SocketAddr> {
        if bytes.len() < 8 {
            return None;
        }
        let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
        let port = u16::from_be_bytes([bytes[2], bytes[3]]);
        if family == 2 && bytes.len() >= 8 {
            let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        } else if family == 10 && bytes.len() >= 24 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[8..24]);
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        } else {
            None
        }
    }

    pub fn enable(socket: &tokio::net::UdpSocket) -> io::Result<()> {
        let local = socket.local_addr()?;
        let (level, optname) = if local.is_ipv6() { (41, 74) } else { (0, 20) };
        let one: i32 = 1;
        let rc = unsafe {
            setsockopt(
                socket.as_raw_fd(),
                level,
                optname,
                &one as *const i32 as *const c_void,
                std::mem::size_of::<i32>() as u32,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn recv_raw(
        socket: &tokio::net::UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
        let mut name = [0u8; 128];
        let mut ctrl = [0u64; 64];
        let mut iov = IoVec {
            base: buf.as_mut_ptr() as *mut c_void,
            len: buf.len(),
        };
        let mut msg = MsgHdr {
            name: name.as_mut_ptr() as *mut c_void,
            namelen: name.len() as u32,
            _pad1: 0,
            iov: &mut iov,
            iovlen: 1,
            control: ctrl.as_mut_ptr() as *mut c_void,
            controllen: std::mem::size_of_val(&ctrl),
            flags: 0,
            _pad2: 0,
        };
        let rc = unsafe { recvmsg(socket.as_raw_fd(), &mut msg, 0) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = rc as usize;
        let name_len = (msg.namelen as usize).min(name.len());
        let peer = parse_sockaddr(&name[..name_len])
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad source sockaddr"))?;
        let mut orig_dst = None;
        let ctrl_len = msg.controllen.min(std::mem::size_of_val(&ctrl));
        let ctrl_bytes = unsafe {
            std::slice::from_raw_parts(ctrl.as_ptr() as *const u8, ctrl_len)
        };
        let mut off = 0usize;
        while off + 16 <= ctrl_len {
            let cmsg_len = usize::from_ne_bytes([
                ctrl_bytes[off],
                ctrl_bytes[off + 1],
                ctrl_bytes[off + 2],
                ctrl_bytes[off + 3],
                ctrl_bytes[off + 4],
                ctrl_bytes[off + 5],
                ctrl_bytes[off + 6],
                ctrl_bytes[off + 7],
            ]);
            let level = i32::from_ne_bytes([
                ctrl_bytes[off + 8],
                ctrl_bytes[off + 9],
                ctrl_bytes[off + 10],
                ctrl_bytes[off + 11],
            ]);
            let ctype = i32::from_ne_bytes([
                ctrl_bytes[off + 12],
                ctrl_bytes[off + 13],
                ctrl_bytes[off + 14],
                ctrl_bytes[off + 15],
            ]);
            if cmsg_len < 16 || off + cmsg_len > ctrl_len {
                break;
            }
            if (level == 0 && ctype == 20) || (level == 41 && ctype == 74) {
                if let Some(addr) = parse_sockaddr(&ctrl_bytes[off + 16..off + cmsg_len]) {
                    orig_dst = Some(addr);
                }
            }
            let step = (cmsg_len + 7) & !7;
            if step == 0 {
                break;
            }
            off += step;
        }
        Ok((n, peer, orig_dst))
    }

    pub async fn recv_from_orig(
        socket: &tokio::net::UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
        loop {
            socket.readable().await?;
            match socket.try_io(tokio::io::Interest::READABLE, || recv_raw(socket, buf)) {
                Ok(v) => return Ok(v),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

fn resolve_target(
    cfg: &DokodemoInbound,
    local_port: u16,
) -> Result<Destination, String> {
    let mut address = cfg.rewrite_address.clone().unwrap_or_else(|| {
        crate::net::Address::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
    });
    let mut port = cfg.rewrite_port.unwrap_or(local_port);
    if let Some(mapped) = cfg.port_map.get(&local_port.to_string()) {
        if !mapped.is_empty() {
            if let Some((host, p)) = mapped.rsplit_once(':') {
                if let Ok(pn) = p.parse::<u16>() {
                    if !host.is_empty() {
                        let host = host.trim_start_matches('[').trim_end_matches(']');
                        address = crate::net::Address::parse(host);
                    }
                    port = pn;
                }
            } else if let Ok(pn) = mapped.parse::<u16>() {
                port = pn;
            }
        }
    }
    Ok(Destination::new(address, port))
}

pub async fn handle(
    app: Arc<App>,
    tag: &str,
    cfg: &DokodemoInbound,
    stream: BoxedStream,
    peer: SocketAddr,
    local_addr: SocketAddr,
    tls: Option<&crate::transport::TlsInfo>,
    orig_dst: Option<SocketAddr>,
) -> Result<(), String> {
    if !cfg.allowed_networks.contains(&Network::Tcp) {
        return Err("tcp not enabled for dokodemo inbound".to_string());
    }
    let target = if cfg.follow_redirect {
        if let Some(orig) = orig_dst {
            Destination::new(
                crate::net::Address::Ip(orig.ip()),
                orig.port(),
            )
        } else if let Some(sni) = tls
            .and_then(|t| t.server_name.as_deref())
            .filter(|s| !s.is_empty())
        {
            Destination::new(
                crate::net::Address::Domain(sni.to_string()),
                cfg.rewrite_port.unwrap_or(local_addr.port()),
            )
        } else {
            resolve_target(cfg, local_addr.port())?
        }
    } else {
        resolve_target(cfg, local_addr.port())?
    };
    app.handle_tcp(
        tag,
        "dokodemo-door",
        None,
        peer,
        local_addr,
        0,
        target,
        stream,
        Vec::new(),
    )
    .await;
    Ok(())
}

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

struct DokodemoUdpSessionState {
    socket: Arc<tokio::net::UdpSocket>,
    sessions: Mutex<HashMap<(SocketAddr, Destination), tokio::sync::mpsc::UnboundedSender<Vec<u8>>>>,
}

struct DokodemoPacketReader {
    rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
}

impl crate::app::PacketReader for DokodemoPacketReader {
    fn read_packet<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Option<Vec<u8>>>> + Send + 'a>> {
        Box::pin(async move {
            match tokio::time::timeout(std::time::Duration::from_secs(60), self.rx.recv()).await {
                Ok(Some(d)) => Ok(Some(d)),
                Ok(None) => Ok(None),
                Err(_) => Ok(None),
            }
        })
    }
}

struct DokodemoPacketWriter {
    socket: Arc<tokio::net::UdpSocket>,
    peer: SocketAddr,
    fake: Option<tokio::net::UdpSocket>,
}

impl crate::app::PacketWriter for DokodemoPacketWriter {
    fn write_packet<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(fake) = &self.fake {
                fake.send_to(data, self.peer).await.map(|_| ())
            } else {
                self.socket.send_to(data, self.peer).await.map(|_| ())
            }
        })
    }
}

#[cfg(target_os = "linux")]
fn open_fake_udp(addr: SocketAddr, mark: Option<i32>) -> Result<tokio::net::UdpSocket, String> {
    use std::os::fd::FromRawFd;
    unsafe {
        let v6 = addr.is_ipv6();
        let domain = if v6 { libc::AF_INET6 } else { libc::AF_INET };
        let fd = libc::socket(
            domain,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        );
        if fd < 0 {
            return Err(format!(
                "failed to create fake udp socket: {}",
                std::io::Error::last_os_error()
            ));
        }
        let std_sock = std::net::UdpSocket::from_raw_fd(fd);
        if let Some(mark) = mark {
            if mark != 0 {
                let rc = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    &mark as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                if rc != 0 {
                    return Err(format!(
                        "failed to set SO_MARK on fake udp socket: {}",
                        std::io::Error::last_os_error()
                    ));
                }
            }
        }
        let one: libc::c_int = 1;
        let (level, opt) = if v6 {
            (libc::SOL_IPV6, 75) // IPV6_TRANSPARENT
        } else {
            (libc::SOL_IP, 19) // IP_TRANSPARENT
        };
        if libc::setsockopt(
            fd,
            level,
            opt,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) != 0
        {
            return Err(format!(
                "failed to set IP_TRANSPARENT on fake udp socket: {}",
                std::io::Error::last_os_error()
            ));
        }
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let rc = if v6 {
            let mut sin6: libc::sockaddr_in6 = std::mem::zeroed();
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = addr.port().to_be();
            if let std::net::IpAddr::V6(ip) = addr.ip() {
                sin6.sin6_addr = libc::in6_addr {
                    s6_addr: ip.octets(),
                };
            }
            libc::bind(
                fd,
                &sin6 as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        } else {
            let mut sin: libc::sockaddr_in = std::mem::zeroed();
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = addr.port().to_be();
            if let std::net::IpAddr::V4(ip) = addr.ip() {
                sin.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(ip.octets()),
                };
            }
            libc::bind(
                fd,
                &sin as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(format!(
                "failed to bind fake udp socket {addr}: {}",
                std::io::Error::last_os_error()
            ));
        }
        tokio::net::UdpSocket::from_std(std_sock)
            .map_err(|e| format!("failed to register fake udp socket {addr}: {e}"))
    }
}

#[cfg(not(target_os = "linux"))]
fn open_fake_udp(_addr: SocketAddr, _mark: Option<i32>) -> Result<tokio::net::UdpSocket, String> {
    Err("fake udp socket is only supported on linux".to_string())
}

pub async fn serve_udp(
    app: Arc<App>,
    tag: &str,
    cfg: &DokodemoInbound,
    socket: Arc<tokio::net::UdpSocket>,
    mark: Option<i32>,
) -> Result<(), String> {
    if !cfg.allowed_networks.contains(&Network::Udp) {
        return Ok(());
    }
    let local_port = socket
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(0);
    let local_addr = socket
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let fixed_target = resolve_target(cfg, local_port)?;
    let follow = cfg.follow_redirect;
    #[cfg(target_os = "linux")]
    if follow {
        udp_orig::enable(&socket)
            .map_err(|e| format!("failed to enable UDP original destination: {e}"))?;
    }
    let state = Arc::new(DokodemoUdpSessionState {
        socket: socket.clone(),
        sessions: Mutex::new(HashMap::new()),
    });
    let mut buf = vec![0u8; 65535];
    loop {
        #[cfg(target_os = "linux")]
        let (n, peer, orig_dst) = if follow {
            udp_orig::recv_from_orig(&socket, &mut buf)
                .await
                .map_err(|e| format!("dokodemo udp recvmsg failed: {e}"))?
        } else {
            let (n, peer) = socket
                .recv_from(&mut buf)
                .await
                .map_err(|e| format!("dokodemo udp recv failed: {e}"))?;
            (n, peer, None)
        };
        #[cfg(not(target_os = "linux"))]
        let (n, peer, orig_dst): (usize, SocketAddr, Option<SocketAddr>) = if follow {
            let (n, peer) = socket
                .recv_from(&mut buf)
                .await
                .map_err(|e| format!("dokodemo udp recv failed: {e}"))?;
            (n, peer, None)
        } else {
            let (n, peer) = socket
                .recv_from(&mut buf)
                .await
                .map_err(|e| format!("dokodemo udp recv failed: {e}"))?;
            (n, peer, None)
        };
        if n == 0 {
            continue;
        }
        let target = if follow {
            match orig_dst {
                Some(o) => Destination::new(crate::net::Address::Ip(o.ip()), o.port()),
                None => fixed_target.clone(),
            }
        } else {
            fixed_target.clone()
        };
        let mut payload = buf[..n].to_vec();
        let overridden = follow && orig_dst.is_some();
        let fake_addr = if overridden {
            match &target.address {
                crate::net::Address::Ip(ip) => Some(SocketAddr::new(*ip, target.port)),
                crate::net::Address::Domain(_) => None,
            }
        } else {
            None
        };
        let key = (peer, target.clone());
        let state2 = state.clone();
        let app2 = app.clone();
        let tag2 = tag.to_string();
        let key2 = key.clone();
        let target2 = target;
        let mut sessions = state.sessions.lock().unwrap();
        if let Some(tx) = sessions.get(&key) {
            match tx.send(payload) {
                Ok(()) => continue,
                Err(e) => payload = e.0,
            }
        }
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let _ = tx.send(payload);
        sessions.insert(key, tx);
        drop(sessions);
        tokio::spawn(async move {
            let mut reader = DokodemoPacketReader { rx };
            let fake = if let Some(addr) = fake_addr {
                match open_fake_udp(addr, mark) {
                    Ok(sock) => Some(sock),
                    Err(e) => {
                        crate::log_warning!("dokodemo udp fake socket failed: {}", e);
                        None
                    }
                }
            } else {
                None
            };
            let mut writer = DokodemoPacketWriter {
                socket: state2.socket.clone(),
                peer,
                fake,
            };
            if let Err(e) = app2
                .handle_udp_packets(
                    &tag2,
                    "dokodemo-door",
                    None,
                    peer,
                    local_addr,
                    0,
                    target2,
                    &mut reader,
                    &mut writer,
                )
                .await
            {
                crate::log_debug!("dokodemo udp session ended: {}", e);
            }
            state2.sessions.lock().unwrap().remove(&key2);
        });
    }
}
