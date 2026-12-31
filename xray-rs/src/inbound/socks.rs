use crate::app::{App, TrafficCounters};
use crate::inbound::SocksInbound;
use crate::net::{Address, Destination};
use crate::outbound;
use crate::proxy::{BoxedStream, OutboundProtocol};
use crate::router::RouteContext;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub async fn handle(
    app: Arc<App>,
    tag: &str,
    cfg: &SocksInbound,
    mut stream: BoxedStream,
    peer: SocketAddr,
    local: SocketAddr,
) -> Result<(), String> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.map_err(|e| e.to_string())?;
    if head[0] != 0x05 {
        return Err(format!("unsupported socks version {}", head[0]));
    }
    let nmethods = head[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await.map_err(|e| e.to_string())?;

    let require_auth = !cfg.accounts.is_empty();
    if require_auth {
        if !methods.contains(&0x02) {
            let _ = stream.write_all(&[0x05, 0xff]).await;
            return Err("socks client does not support username/password auth".to_string());
        }
        stream.write_all(&[0x05, 0x02]).await.map_err(|e| e.to_string())?;
        let mut ver = [0u8; 1];
        stream.read_exact(&mut ver).await.map_err(|e| e.to_string())?;
        if ver[0] != 0x01 {
            return Err("unsupported socks auth version".to_string());
        }
        let mut ulen = [0u8; 1];
        stream.read_exact(&mut ulen).await.map_err(|e| e.to_string())?;
        let mut user = vec![0u8; ulen[0] as usize];
        stream.read_exact(&mut user).await.map_err(|e| e.to_string())?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await.map_err(|e| e.to_string())?;
        let mut pass = vec![0u8; plen[0] as usize];
        stream.read_exact(&mut pass).await.map_err(|e| e.to_string())?;
        let user = String::from_utf8_lossy(&user).to_string();
        let pass = String::from_utf8_lossy(&pass).to_string();
        let ok = cfg.accounts.get(&user).map(|p| p == &pass).unwrap_or(false);
        if !ok {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            return Err(format!("socks auth failed for user {user}"));
        }
        stream.write_all(&[0x01, 0x00]).await.map_err(|e| e.to_string())?;
    } else {
        if !methods.contains(&0x00) {
            let _ = stream.write_all(&[0x05, 0xff]).await;
            return Err("socks client does not support no-auth".to_string());
        }
        stream.write_all(&[0x05, 0x00]).await.map_err(|e| e.to_string())?;
    }

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await.map_err(|e| e.to_string())?;
    if req[0] != 0x05 {
        return Err("invalid socks request".to_string());
    }
    let cmd = req[1];
    let address = read_socks_address(&mut stream, req[3]).await?;
    let mut port_b = [0u8; 2];
    stream.read_exact(&mut port_b).await.map_err(|e| e.to_string())?;
    let port = u16::from_be_bytes(port_b);

    if cmd == 0x03 {
        if !cfg.udp_enabled {
            let reply = [0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
            let _ = stream.write_all(&reply).await;
            return Err("socks UDP is not enabled".to_string());
        }
        return handle_udp_associate(app, tag, stream, peer, local, Destination::new(address, port)).await;
    }
    if cmd != 0x01 {
        let reply = [0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let _ = stream.write_all(&reply).await;
        return Err(format!("socks command {cmd} not supported yet"));
    }
    let target = Destination::new(address, port);
    let reply = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    stream.write_all(&reply).await.map_err(|e| e.to_string())?;
    app.handle_tcp(tag, "socks", None, peer, local, 0, target, stream, Vec::new())
        .await;
    Ok(())
}

async fn read_socks_address(stream: &mut BoxedStream, atyp: u8) -> Result<Address, String> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            Ok(Address::Ip(IpAddr::V4(Ipv4Addr::from(b))))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(|e| e.to_string())?;
            let mut b = vec![0u8; len[0] as usize];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            Ok(Address::Domain(String::from_utf8_lossy(&b).to_string()))
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            Ok(Address::Ip(IpAddr::V6(Ipv6Addr::from(b))))
        }
        other => Err(format!("unsupported socks address type {other}")),
    }
}

fn parse_socks_addr_slice(data: &[u8], mut i: usize) -> Result<(Address, u16, usize), String> {
    if i >= data.len() {
        return Err("truncated socks address".to_string());
    }
    let atyp = data[i];
    i += 1;
    let addr = match atyp {
        0x01 => {
            if i + 4 > data.len() {
                return Err("truncated socks ipv4".to_string());
            }
            let mut b = [0u8; 4];
            b.copy_from_slice(&data[i..i + 4]);
            i += 4;
            Address::Ip(IpAddr::V4(Ipv4Addr::from(b)))
        }
        0x03 => {
            if i >= data.len() {
                return Err("truncated socks domain length".to_string());
            }
            let len = data[i] as usize;
            i += 1;
            if i + len > data.len() {
                return Err("truncated socks domain".to_string());
            }
            let d = String::from_utf8_lossy(&data[i..i + len]).to_string();
            i += len;
            Address::Domain(d)
        }
        0x04 => {
            if i + 16 > data.len() {
                return Err("truncated socks ipv6".to_string());
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&data[i..i + 16]);
            i += 16;
            Address::Ip(IpAddr::V6(Ipv6Addr::from(b)))
        }
        other => return Err(format!("unsupported socks address type {other}")),
    };
    if i + 2 > data.len() {
        return Err("truncated socks port".to_string());
    }
    let port = u16::from_be_bytes([data[i], data[i + 1]]);
    Ok((addr, port, i + 2))
}

async fn handle_udp_associate(
    app: Arc<App>,
    tag: &str,
    mut stream: BoxedStream,
    peer: SocketAddr,
    local: SocketAddr,
    _requested: Destination,
) -> Result<(), String> {
    let client_sock = Arc::new(
        tokio::net::UdpSocket::bind(SocketAddr::new(local.ip(), 0))
            .await
            .map_err(|e| format!("failed to bind socks udp socket: {e}"))?,
    );
    let bnd = client_sock
        .local_addr()
        .map_err(|e| format!("failed to get socks udp address: {e}"))?;
    let mut reply = vec![0x05, 0x00, 0x00];
    outbound::encode_socks_addr(&mut reply, &Address::Ip(bnd.ip()), bnd.port());
    stream
        .write_all(&reply)
        .await
        .map_err(|e| format!("failed to send socks udp reply: {e}"))?;

    let relay = async {
        let mut cbuf = vec![0u8; 65535];
        let mut client_addr: Option<SocketAddr> = None;
        let mut last_counters: Option<TrafficCounters> = None;
        let mut proxy_sessions: std::collections::HashMap<
            (SocketAddr, String, u16, String),
            tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        > = std::collections::HashMap::new();
        loop {
            tokio::select! {
                r = client_sock.recv_from(&mut cbuf) => {
                    let (n, from) = match r {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    client_addr = Some(from);
                    if n < 4 || cbuf[2] != 0 {
                        continue;
                    }
                    let (addr, port, hdr_end) = match parse_socks_addr_slice(&cbuf[..n], 3) {
                        Ok(v) => v,
                        Err(e) => {
                            crate::log_debug!("socks udp bad packet: {}", e);
                            continue;
                        }
                    };
                    let payload = &cbuf[hdr_end..n];
                    if payload.is_empty() {
                        continue;
                    }
                    let mut dest = Destination::new(addr, port);
                    let mut fake_protocol = None;
                    if app.sniffing_for(tag).enabled {
                        if let Address::Ip(ip) = dest.address {
                            if let Some(d) = app.dns.fake_dns().and_then(|f| f.domain_for_ip(ip)) {
                                dest.address = Address::Domain(d);
                                fake_protocol = Some("fakedns".to_string());
                            }
                        }
                    }
                    let ctx = RouteContext {
                        inbound_tag: tag.to_string(),
                        network: Some(crate::net::Network::Udp),
                        source_ips: vec![peer.ip()],
                        target_ips: match &dest.address {
                            Address::Ip(ip) => vec![*ip],
                            Address::Domain(_) => Vec::new(),
                        },
                        resolved_target_ips: Vec::new(),
                        local_ips: vec![local.ip()],
                        source_port: peer.port(),
                        target_port: dest.port,
                        local_port: local.port(),
                        vless_route: 0,
                        target_domain: dest.address.domain().map(|s| s.to_string()),
                        protocol: fake_protocol.or_else(|| Some("socks".to_string())),
                        user: None,
                        attrs: std::collections::HashMap::new(),
                        inbound_name: Some("socks".to_string()),
                        level: None,
                        original_target: Some(format!(
                            "udp:{}:{}",
                            match &dest.address {
                                Address::Ip(std::net::IpAddr::V6(v6)) => format!("[{v6}]"),
                                Address::Ip(std::net::IpAddr::V4(v4)) => v4.to_string(),
                                Address::Domain(d) => d.clone(),
                            },
                            dest.port
                        )),
                        route_target: None,
                    };
                    let decision = match app.pick_route(&ctx).await {
                        Ok(d) => d,
                        Err(e) => {
                            crate::log_debug!("socks udp route failed: {}", e);
                            continue;
                        }
                    };
                    if let Some(portal) = app.get_reverse_portal(&decision.outbound_tag) {
                        let key = (
                            from,
                            dest.address.to_string(),
                            dest.port,
                            decision.outbound_tag.clone(),
                        );
                        if let Some(tx) = proxy_sessions.get(&key) {
                            if tx.send(payload.to_vec()).is_ok() {
                                let counters = TrafficCounters::new(
                                    &app,
                                    tag,
                                    Some(&decision.outbound_tag),
                                    None,
                                    0,
                                );
                                counters.add_up(payload.len() as i64);
                                last_counters = Some(counters);
                                continue;
                            }
                        }
                        let (mut up_reader, mut up_writer) =
                            match portal.open_udp(&dest, peer, local) {
                                Ok(v) => v,
                                Err(e) => {
                                    crate::log_debug!(
                                        "socks udp dial reverse portal {} failed: {}",
                                        decision.outbound_tag,
                                        e
                                    );
                                    continue;
                                }
                            };
                        if let Err(e) = up_writer.write_packet(payload).await {
                            crate::log_debug!("socks udp initial write failed: {}", e);
                            continue;
                        }
                        let counters = TrafficCounters::new(
                            &app,
                            tag,
                            Some(&decision.outbound_tag),
                            None,
                            0,
                        );
                        counters.add_up(payload.len() as i64);
                        last_counters = Some(counters.clone());
                        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                        proxy_sessions.insert(key, tx);
                        let sock = client_sock.clone();
                        let dest2 = dest.clone();
                        let caddr = from;
                        tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    msg = rx.recv() => {
                                        match msg {
                                            Some(payload2) => {
                                                if up_writer.write_packet(&payload2).await.is_err() {
                                                    break;
                                                }
                                            }
                                            None => break,
                                        }
                                    }
                                    res = up_reader.read_packet() => {
                                        match res {
                                            Ok(Some(payload2)) => {
                                                let mut resp = Vec::with_capacity(32 + payload2.len());
                                                resp.extend_from_slice(&[0, 0, 0]);
                                                outbound::encode_socks_addr(
                                                    &mut resp,
                                                    &dest2.address,
                                                    dest2.port,
                                                );
                                                resp.extend_from_slice(&payload2);
                                                if sock.send_to(&resp, caddr).await.is_err() {
                                                    break;
                                                }
                                                counters.add_down(payload2.len() as i64);
                                            }
                                            _ => break,
                                        }
                                    }
                                }
                            }
                        });
                        continue;
                    }
                    let Some(ob) = app.get_outbound(&decision.outbound_tag) else {
                        continue;
                    };
                    match &ob.protocol {
                        OutboundProtocol::Blackhole => {}
                        other => {
                            let key = (
                                from,
                                dest.address.to_string(),
                                dest.port,
                                ob.tag.clone(),
                            );
                            if let Some(tx) = proxy_sessions.get(&key) {
                                if tx.send(payload.to_vec()).is_ok() {
                                    let counters = TrafficCounters::new(&app, tag, Some(&ob.tag), None, 0);
                                    counters.add_up(payload.len() as i64);
                                    last_counters = Some(counters);
                                    continue;
                                }
                            }
                            let (mut up_reader, mut up_writer) =
                                match outbound::dial_udp_with_inbound(&ob, &dest, Some("socks"), Some(&app)).await {
                                    Ok(v) => v,
                                    Err(e) => {
                                        crate::log_debug!(
                                            "socks udp dial {} ({}) failed: {}",
                                            ob.tag,
                                            other_name(other),
                                            e
                                        );
                                        continue;
                                    }
                                };
                            if let Err(e) = up_writer.write_packet(payload).await {
                                crate::log_debug!("socks udp initial write failed: {}", e);
                                continue;
                            }
                            let counters = TrafficCounters::new(&app, tag, Some(&ob.tag), None, 0);
                            counters.add_up(payload.len() as i64);
                            last_counters = Some(counters.clone());
                            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                            proxy_sessions.insert(key, tx);
                            let sock = client_sock.clone();
                            let app2 = app.clone();
                            let dest2 = dest.clone();
                            let caddr = from;
                            tokio::spawn(async move {
                                let _ = app2;
                                loop {
                                    tokio::select! {
                                        msg = rx.recv() => {
                                            match msg {
                                                Some(payload2) => {
                                                    if up_writer.write_packet(&payload2).await.is_err() {
                                                        break;
                                                    }
                                                }
                                                None => break,
                                            }
                                        }
                                        res = up_reader.read_packet() => {
                                            match res {
                                                Ok(Some(payload2)) => {
                                                    let mut resp = Vec::with_capacity(32 + payload2.len());
                                                    resp.extend_from_slice(&[0, 0, 0]);
                                                    outbound::encode_socks_addr(
                                                        &mut resp,
                                                        &dest2.address,
                                                        dest2.port,
                                                    );
                                                    resp.extend_from_slice(&payload2);
                                                    if sock.send_to(&resp, caddr).await.is_err() {
                                                        break;
                                                    }
                                                    counters.add_down(payload2.len() as i64);
                                                }
                                                _ => break,
                                            }
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            }
        }
        Ok::<(), String>(())
    };
    let control = async {
        let mut b = [0u8; 1];
        loop {
            match stream.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    };
    tokio::select! {
        _ = control => {}
        r = relay => r?,
    }
    Ok(())
}

fn other_name(p: &OutboundProtocol) -> &'static str {
    match p {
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
