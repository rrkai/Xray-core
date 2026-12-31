use base64::Engine as _;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use xray_rs::app::{parse_stream_json, App};
use xray_rs::config::XrayConfig;
use xray_rs::dns::DnsResolver;

const UUID: &str = "11111111-1111-1111-1111-111111111111";

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn temp_dir(name: &str) -> PathBuf {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "xray-rs-feature-{name}-{}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

async fn build_app(cfg: serde_json::Value) -> Arc<App> {
    let text = cfg.to_string();
    let parsed: XrayConfig = serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!("config parse failed: {e}\n{text}");
    });
    App::build(parsed, Vec::new(), Vec::new())
        .await
        .unwrap_or_else(|e| panic!("App::build failed: {e}"))
}

async fn spawn_tcp_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

async fn spawn_udp_echo() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, from)) => {
                    let mut out = b"UDP-OK:".to_vec();
                    out.extend_from_slice(&buf[..n]);
                    let _ = sock.send_to(&out, from).await;
                }
                Err(_) => break,
            }
        }
    });
    port
}

fn encode_dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn dns_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&0x1234u16.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&encode_dns_name(name));
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

fn dns_question_end(pkt: &[u8]) -> Option<usize> {
    let mut off = 12usize;
    while off < pkt.len() {
        let len = pkt[off] as usize;
        if len == 0 {
            off += 1;
            return Some(off + 4);
        }
        if len & 0xc0 != 0 {
            return Some(off + 2 + 4);
        }
        off += 1 + len;
    }
    None
}

fn dns_query_name(pkt: &[u8]) -> String {
    let mut off = 12usize;
    let mut labels = Vec::new();
    while off < pkt.len() {
        let len = pkt[off] as usize;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            break;
        }
        off += 1;
        if off + len > pkt.len() {
            break;
        }
        labels.push(String::from_utf8_lossy(&pkt[off..off + len]).to_string());
        off += len;
    }
    labels.join(".")
}

fn parse_dns_a(pkt: &[u8]) -> Option<Ipv4Addr> {
    let mut off = dns_question_end(pkt)?;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    for _ in 0..ancount {
        if off >= pkt.len() {
            return None;
        }
        if pkt[off] & 0xc0 == 0xc0 {
            off += 2;
        } else {
            while off < pkt.len() && pkt[off] != 0 {
                off += 1 + pkt[off] as usize;
            }
            off += 1;
        }
        if off + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        if off + rdlen > pkt.len() {
            return None;
        }
        if rtype == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(
                pkt[off],
                pkt[off + 1],
                pkt[off + 2],
                pkt[off + 3],
            ));
        }
        off += rdlen;
    }
    None
}

async fn spawn_dns_server(record_ip: Ipv4Addr) -> (u16, Arc<Mutex<Vec<String>>>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let log2 = log.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (n, from) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            let query = &buf[..n];
            if let Some(qend) = dns_question_end(query) {
                let name = dns_query_name(query);
                log2.lock().unwrap().push(name);
                let qtype = u16::from_be_bytes([query[qend - 4], query[qend - 3]]);
                let mut resp = Vec::new();
                resp.extend_from_slice(&query[0..2]);
                resp.extend_from_slice(&0x8180u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&(if qtype == 1 { 1u16 } else { 0u16 }).to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&query[12..qend]);
                if qtype == 1 {
                    resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    resp.extend_from_slice(&record_ip.octets());
                }
                let _ = sock.send_to(&resp, from).await;
            }
        }
    });
    (port, log)
}

async fn socks_connect(proxy_port: u16, host: &str, target_port: u16) -> Result<TcpStream, String> {
    let mut s = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .map_err(|e| e.to_string())?;
    s.write_all(&[5, 1, 0]).await.map_err(|e| e.to_string())?;
    let mut auth = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut auth))
        .await
        .map_err(|_| "socks auth timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if auth != [5, 0] {
        return Err(format!("bad socks auth {auth:?}"));
    }
    let mut req = vec![5, 1, 0];
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        req.push(1);
        req.extend_from_slice(&ip.octets());
    } else {
        req.push(3);
        req.push(host.len() as u8);
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).await.map_err(|e| e.to_string())?;
    let mut hdr = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut hdr))
        .await
        .map_err(|_| "socks connect reply timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if hdr[0] != 5 || hdr[1] != 0 {
        return Err(format!("socks connect failed {hdr:?}"));
    }
    let extra = match hdr[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            l[0] as usize + 2
        }
        a => return Err(format!("bad socks atyp {a}")),
    };
    let mut tail = vec![0u8; extra];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut tail))
        .await
        .map_err(|_| "socks connect tail timeout".to_string())?
        .map_err(|e| e.to_string())?;
    Ok(s)
}

async fn read_exact_to(s: &mut TcpStream, buf: &mut [u8]) -> Result<(), String> {
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(buf))
        .await
        .map_err(|_| "socks read timeout".to_string())?
        .map_err(|e| e.to_string())?;
    Ok(())
}

async fn socks_udp_assoc(proxy_port: u16) -> Result<(TcpStream, UdpSocket, SocketAddr), String> {
    let mut s = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect(("127.0.0.1", proxy_port)),
    )
    .await
    .map_err(|_| "socks connect timeout".to_string())?
    .map_err(|e| e.to_string())?;
    s.write_all(&[5, 1, 0]).await.map_err(|e| e.to_string())?;
    let mut auth = [0u8; 2];
    read_exact_to(&mut s, &mut auth).await?;
    if auth != [5, 0] {
        return Err(format!("bad socks auth {auth:?}"));
    }
    s.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| e.to_string())?;
    let mut hdr = [0u8; 4];
    read_exact_to(&mut s, &mut hdr).await?;
    if hdr[0] != 5 || hdr[1] != 0 {
        return Err(format!("udp associate failed {hdr:?}"));
    }
    let ip = match hdr[3] {
        1 => {
            let mut b = [0u8; 4];
            read_exact_to(&mut s, &mut b).await?;
            IpAddr::V4(Ipv4Addr::from(b))
        }
        4 => {
            let mut b = [0u8; 16];
            read_exact_to(&mut s, &mut b).await?;
            IpAddr::from(b)
        }
        _ => return Err("bad udp relay atyp".to_string()),
    };
    let mut portb = [0u8; 2];
    read_exact_to(&mut s, &mut portb).await?;
    let relay = SocketAddr::new(ip, u16::from_be_bytes(portb));
    let udp = UdpSocket::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
    Ok((s, udp, relay))
}

fn socks_udp_packet(ip: Ipv4Addr, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0, 0, 0, 1];
    p.extend_from_slice(&ip.octets());
    p.extend_from_slice(&port.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

fn strip_socks_udp(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 4 {
        return None;
    }
    let off = match data[3] {
        1 => 4 + 4 + 2,
        4 => 4 + 16 + 2,
        3 => {
            if data.len() < 5 {
                return None;
            }
            4 + 1 + data[4] as usize + 2
        }
        _ => return None,
    };
    data.get(off..)
}

async fn socks_udp_query(
    proxy_port: u16,
    target_ip: Ipv4Addr,
    target_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let (_ctrl, udp, relay) = socks_udp_assoc(proxy_port).await?;
    let pkt = socks_udp_packet(target_ip, target_port, payload);
    udp.send_to(&pkt, relay).await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 8192];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .map_err(|_| "socks udp response timeout".to_string())?
        .map_err(|e| e.to_string())?;
    strip_socks_udp(&buf[..n])
        .map(|x| x.to_vec())
        .ok_or_else(|| "invalid socks udp response".to_string())
}

async fn tcp_echo_through(
    proxy_port: u16,
    host: &str,
    target_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let mut s = socks_connect(proxy_port, host, target_port).await?;
    s.write_all(payload).await.map_err(|e| e.to_string())?;
    let mut out = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut out))
        .await
        .map_err(|_| "tcp echo read timeout".to_string())?
        .map_err(|e| e.to_string())?;
    Ok(out)
}

#[tokio::test]
async fn dns_hosts_upstream_and_outbound() {
    let echo_port = spawn_tcp_echo().await;
    let (dns_port, dns_log) = spawn_dns_server(Ipv4Addr::new(127, 0, 0, 1)).await;
    let socks_port = free_port();
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": true}
        }],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIP", "finalRules": [{"action": "allow"}]}},
            {"tag": "dns-out", "protocol": "dns", "settings": {
                "rewriteAddress": "127.0.0.1", "rewritePort": dns_port, "rewriteNetwork": "udp",
                "rules": [{"domain": ["rewrite.test"], "action": "direct"}]
            }}
        ],
        "dns": {
            "servers": [{"address": "127.0.0.1", "port": dns_port}],
            "hosts": {"host.test": "127.0.0.1"}
        },
        "routing": {"rules": [{"type": "field", "port": 53, "outboundTag": "dns-out"}]}
    });
    let _app = build_app(cfg).await;

    assert_eq!(
        tcp_echo_through(socks_port, "host.test", echo_port, b"host-echo").await.unwrap(),
        b"host-echo"
    );
    assert_eq!(
        tcp_echo_through(socks_port, "upstream.test", echo_port, b"up-echo").await.unwrap(),
        b"up-echo"
    );

    let resp = socks_udp_query(
        socks_port,
        Ipv4Addr::new(8, 8, 8, 8),
        53,
        &dns_query("upstream.test", 1),
    )
    .await
    .unwrap();
    assert_eq!(parse_dns_a(&resp), Some(Ipv4Addr::new(127, 0, 0, 1)));
    assert_eq!(
        u16::from_be_bytes([resp[0], resp[1]]),
        0x1234,
        "DNS response must preserve query id"
    );

    let resp_rewrite = socks_udp_query(
        socks_port,
        Ipv4Addr::new(8, 8, 8, 8),
        53,
        &dns_query("rewrite.test", 1),
    )
    .await
    .unwrap();
    assert_eq!(parse_dns_a(&resp_rewrite), Some(Ipv4Addr::new(127, 0, 0, 1)));

    let resp_host = socks_udp_query(
        socks_port,
        Ipv4Addr::new(8, 8, 8, 8),
        53,
        &dns_query("host.test", 1),
    )
    .await
    .unwrap();
    assert_eq!(parse_dns_a(&resp_host), Some(Ipv4Addr::new(127, 0, 0, 1)));

    let seen = dns_log.lock().unwrap().clone();
    assert!(seen.iter().any(|n| n == "upstream.test"), "upstream log: {seen:?}");
    assert!(seen.iter().any(|n| n == "rewrite.test"), "rewrite log: {seen:?}");
}

#[tokio::test]
async fn fakedns_dns_and_tcp_udp_sniffing() {
    let echo_port = spawn_tcp_echo().await;
    let udp_echo_port = spawn_udp_echo().await;
    let (dns_port, dns_log) = spawn_dns_server(Ipv4Addr::new(127, 0, 0, 1)).await;
    let socks_port = free_port();
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": true},
            "sniffing": {"enabled": true, "destOverride": ["fakedns"]}
        }],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIP", "finalRules": [{"action": "allow"}]}},
            {"tag": "dns-out", "protocol": "dns", "settings": {}}
        ],
        "dns": {
            "servers": ["fakedns", {"address": "127.0.0.1", "port": dns_port}]
        },
        "fakedns": {"ipPool": "198.18.0.0/15", "poolSize": 1024},
        "routing": {"rules": [{"type": "field", "port": 53, "outboundTag": "dns-out"}]}
    });
    let _app = build_app(cfg).await;

    let resp = socks_udp_query(
        socks_port,
        Ipv4Addr::new(8, 8, 8, 8),
        53,
        &dns_query("fake.test", 1),
    )
    .await
    .unwrap();
    let fake_ip = parse_dns_a(&resp).expect("fake dns answer");
    assert!(
        fake_ip.octets()[0] == 198 && (fake_ip.octets()[1] == 18 || fake_ip.octets()[1] == 19),
        "expected fake ip in 198.18.0.0/15, got {fake_ip}"
    );

    let echoed = tcp_echo_through(socks_port, &fake_ip.to_string(), echo_port, b"fake-tcp")
        .await
        .expect("TCP to fake ip should be restored to domain and resolved via real upstream");
    assert_eq!(echoed, b"fake-tcp");

    let udp_resp = socks_udp_query(socks_port, fake_ip, udp_echo_port, b"fake-udp")
        .await
        .expect("UDP to fake ip should be restored to domain");
    assert_eq!(udp_resp, b"UDP-OK:fake-udp");

    let seen = dns_log.lock().unwrap().clone();
    assert!(
        seen.iter().any(|n| n == "fake.test"),
        "freedom resolution must skip fakedns and query real upstream, log={seen:?}"
    );
}

async fn spawn_mock_socks_proxy() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let log2 = log.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            let log3 = log2.clone();
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if s.read_exact(&mut head).await.is_err() || head[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                if s.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if s.write_all(&[5, 0]).await.is_err() {
                    return;
                }
                let mut req = [0u8; 4];
                if s.read_exact(&mut req).await.is_err() {
                    return;
                }
                let host = match req[3] {
                    1 => {
                        let mut b = [0u8; 4];
                        if s.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        Ipv4Addr::from(b).to_string()
                    }
                    3 => {
                        let mut l = [0u8; 1];
                        if s.read_exact(&mut l).await.is_err() {
                            return;
                        }
                        let mut b = vec![0u8; l[0] as usize];
                        if s.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&b).to_string()
                    }
                    _ => return,
                };
                let mut p = [0u8; 2];
                if s.read_exact(&mut p).await.is_err() {
                    return;
                }
                log3.lock()
                    .unwrap()
                    .push(format!("{host}:{}", u16::from_be_bytes(p)));
                if s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.is_err() {
                    return;
                }
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, log)
}

#[tokio::test]
async fn send_through_dialer_proxy_and_proxy_protocol() {
    // sendThrough binds the outbound source address.
    let report = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let report_port = report.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = match report.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let peer = s.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
                let _ = s.write_all(peer.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    let socks_port = free_port();
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [{
            "tag": "direct", "protocol": "freedom", "sendThrough": "127.0.0.2",
            "settings": {"finalRules": [{"action": "allow"}]}
        }]
    });
    let _app = build_app(cfg).await;
    let mut s = socks_connect(socks_port, "127.0.0.1", report_port).await.unwrap();
    let mut peer = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut peer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&peer, b"127.0.0.2");

    // proxySettings.tag routes outbound dialing through another outbound.
    let (mock_port, mock_log) = spawn_mock_socks_proxy().await;
    let echo_port = spawn_tcp_echo().await;
    let socks_port2 = free_port();
    let cfg2 = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port2,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [
            {
                "tag": "direct", "protocol": "freedom", "settings": {},
                "proxySettings": {"tag": "via-socks"}
            },
            {
                "tag": "via-socks", "protocol": "socks",
                "settings": {"servers": [{"address": "127.0.0.1", "port": mock_port}]}
            }
        ]
    });
    let _app2 = build_app(cfg2).await;
    assert_eq!(
        tcp_echo_through(socks_port2, "127.0.0.1", echo_port, b"via-proxy")
            .await
            .unwrap(),
        b"via-proxy"
    );
    let seen = mock_log.lock().unwrap().clone();
    assert_eq!(seen, vec![format!("127.0.0.1:{echo_port}")]);

    // proxySettings.tag and sockopt.dialerProxy must conflict.
    let bad = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [],
        "outbounds": [
            {
                "tag": "direct", "protocol": "freedom", "settings": {},
                "proxySettings": {"tag": "via"},
                "streamSettings": {"sockopt": {"dialerProxy": "via"}}
            },
            {
                "tag": "via", "protocol": "socks",
                "settings": {"servers": [{"address": "127.0.0.1", "port": mock_port}]}
            }
        ]
    });
    let bad_cfg: XrayConfig = serde_json::from_value(bad).unwrap();
    let err = App::build(bad_cfg, Vec::new(), Vec::new()).await.err().unwrap();
    assert!(err.contains("conflicted"), "unexpected error: {err}");

    // acceptProxyProtocol consumes HAProxy PROXY v1 and v2 headers before SOCKS.
    let proxy_port = free_port();
    let cfg3 = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": proxy_port,
            "protocol": "socks", "settings": {"auth": "noauth"},
            "streamSettings": {"sockopt": {"acceptProxyProtocol": true}}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]
    });
    let _app3 = build_app(cfg3).await;
    for v2 in [false, true] {
        let mut s = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        if v2 {
            let mut hdr = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
            hdr.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]);
            hdr.extend_from_slice(&[1, 2, 3, 4, 127, 0, 0, 1]);
            hdr.extend_from_slice(&5555u16.to_be_bytes());
            hdr.extend_from_slice(&1234u16.to_be_bytes());
            s.write_all(&hdr).await.unwrap();
        } else {
            s.write_all(b"PROXY TCP4 1.2.3.4 127.0.0.1 5555 1234\r\n")
                .await
                .unwrap();
        }
        s.write_all(&[5, 1, 0]).await.unwrap();
        let mut auth = [0u8; 2];
        s.read_exact(&mut auth).await.unwrap();
        assert_eq!(auth, [5, 0]);
        let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
        req.extend_from_slice(&echo_port.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0);
        s.write_all(b"pp-data").await.unwrap();
        let mut out = [0u8; 7];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut out))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&out, b"pp-data");
    }
}

#[tokio::test]
async fn client_mux_tcp_and_udp() {
    let echo_port = spawn_tcp_echo().await;
    let udp_echo_port = spawn_udp_echo().await;
    let vless_port = free_port();
    let server_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "vless-in", "listen": "127.0.0.1", "port": vless_port,
            "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]
    });
    let _server = build_app(server_cfg).await;

    let socks_port = free_port();
    let client_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": true}
        }],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"address": "127.0.0.1", "port": vless_port, "id": UUID, "encryption": "none"},
            "muxSettings": {
                "enabled": true, "concurrency": 4,
                "xudpConcurrency": 0, "xudpProxyUDP443": "allow"
            }
        }]
    });
    let _client = build_app(client_cfg).await;

    // Multiple TCP sessions share the mux connections.
    for i in 0..3 {
        let payload = format!("mux-tcp-{i}");
        let got = tcp_echo_through(socks_port, "127.0.0.1", echo_port, payload.as_bytes())
            .await
            .unwrap();
        assert_eq!(got, payload.as_bytes());
    }

    // UDP uses the same mux pool (xudpConcurrency == 0).
    let resp = socks_udp_query(
        socks_port,
        Ipv4Addr::new(127, 0, 0, 1),
        udp_echo_port,
        b"mux-udp",
    )
    .await
    .unwrap();
    assert_eq!(resp, b"UDP-OK:mux-udp");

    // Separate UDP mux pool (xudpConcurrency > 0) also works.
    let socks_port2 = free_port();
    let client_cfg2 = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port2,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": true}
        }],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"address": "127.0.0.1", "port": vless_port, "id": UUID, "encryption": "none"},
            "muxSettings": {
                "enabled": true, "concurrency": 4,
                "xudpConcurrency": 2, "xudpProxyUDP443": "allow"
            }
        }]
    });
    let _client2 = build_app(client_cfg2).await;
    let resp2 = socks_udp_query(
        socks_port2,
        Ipv4Addr::new(127, 0, 0, 1),
        udp_echo_port,
        b"mux-xudp",
    )
    .await
    .unwrap();
    assert_eq!(resp2, b"UDP-OK:mux-xudp");
    assert_eq!(
        tcp_echo_through(socks_port2, "127.0.0.1", echo_port, b"xudp-tcp")
            .await
            .unwrap(),
        b"xudp-tcp"
    );
}

#[tokio::test]
async fn observatory_least_ping_balancer() {
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_port = probe.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = match probe.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = s.shutdown().await;
            });
        }
    });
    let echo_port = spawn_tcp_echo().await;
    let socks_port = free_port();
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [
            {"tag": "good", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}},
            {"tag": "bad", "protocol": "blackhole", "settings": {}}
        ],
        "observatory": {
            "subjectSelector": ["good", "bad"],
            "probeURL": format!("http://127.0.0.1:{probe_port}/probe"),
            "probeInterval": "500ms",
            "enableConcurrency": true
        },
        "routing": {
            "balancers": [{
                "tag": "bal",
                "selector": ["good", "bad"],
                "strategy": {"type": "leastPing"}
            }],
            "rules": [{"type": "field", "balancerTag": "bal"}]
        }
    });
    let _app = build_app(cfg).await;
    let mut ok = false;
    let mut last = String::new();
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        match tcp_echo_through(socks_port, "127.0.0.1", echo_port, b"bal-echo").await {
            Ok(v) if v == b"bal-echo" => {
                ok = true;
                break;
            }
            Ok(v) => last = format!("unexpected echo {v:?}"),
            Err(e) => last = e,
        }
    }
    assert!(ok, "leastPing balancer never selected alive outbound: {last}");

    // Validate the other strategy configs (including leastLoad settings) parse.
    let parse_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [],
        "outbounds": [
            {"tag": "a", "protocol": "freedom", "settings": {}},
            {"tag": "b", "protocol": "freedom", "settings": {}}
        ],
        "routing": {
            "balancers": [
                {"tag": "r", "selector": ["a", "b"], "strategy": {"type": "random"}},
                {"tag": "rr", "selector": ["a", "b"], "strategy": {"type": "roundRobin"}},
                {
                    "tag": "ll", "selector": ["a", "b"],
                    "strategy": {
                        "type": "leastLoad",
                        "settings": {
                            "costs": [{"regexp": true, "match": "\\d+", "value": 2.0}],
                            "baselines": ["100ms", "500ms"],
                            "expected": 1,
                            "maxRTT": "2s",
                            "tolerance": 0.2
                        }
                    }
                }
            ],
            "rules": []
        }
    });
    let parsed: XrayConfig = serde_json::from_value(parse_cfg).unwrap();
    let _ = App::build(parsed, Vec::new(), Vec::new()).await.unwrap();
}

fn make_cert(dir: &Path, domain: &str) -> (PathBuf, PathBuf, String) {
    let leaf = dir.join("leaf");
    let out = Command::new(env!("CARGO_BIN_EXE_xray"))
        .args(["tls", "cert", "-domain", domain, "-file"])
        .arg(&leaf)
        .output()
        .expect("run cert generator");
    assert!(
        out.status.success(),
        "cert generation failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("cert generator json");
    let cert_text = value["certificate"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let key_text = value["key"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let cert_path = leaf.with_extension("crt");
    let key_path = leaf.with_extension("key");
    fs::write(&cert_path, format!("{cert_text}\n")).unwrap();
    fs::write(&key_path, format!("{key_text}\n")).unwrap();
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let start = cert_text.find(begin).unwrap() + begin.len();
    let stop = cert_text[start..].find(end).unwrap() + start;
    let b64: String = cert_text[start..stop].chars().filter(|c| !c.is_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .unwrap();
    let pin = Sha256::digest(&der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    (cert_path, key_path, pin)
}

#[tokio::test]
async fn tls_advanced_and_finalmask_fragment() {
    let dir = temp_dir("tls-fragment");
    let domain = "fragment.test";
    let (cert_path, key_path, pin) = make_cert(&dir, domain);
    let keylog = dir.join("keylog.txt");
    let echo_port = spawn_tcp_echo().await;
    let vless_port = free_port();

    let server_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "vless-in", "listen": "127.0.0.1", "port": vless_port,
            "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "certificates": [{
                        "certificateFile": cert_path.to_string_lossy(),
                        "keyFile": key_path.to_string_lossy()
                    }],
                    "minVersion": "1.3",
                    "maxVersion": "1.3",
                    "cipherSuites": "TLS13_AES_256_GCM_SHA384",
                    "curvePreferences": ["X25519"]
                }
            }
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]
    });
    let _server = build_app(server_cfg).await;

    let socks_port = free_port();
    let client_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"address": "127.0.0.1", "port": vless_port, "id": UUID, "encryption": "none"},
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": domain,
                    "pinnedPeerCertSha256": pin,
                    "disableSystemRoot": true,
                    "enableSessionResumption": true,
                    "minVersion": "1.3",
                    "maxVersion": "1.3",
                    "cipherSuites": "TLS13_AES_256_GCM_SHA384",
                    "curvePreferences": ["X25519"],
                    "masterKeyLog": keylog.to_string_lossy()
                },
                "finalmask": {
                    "tcp": [{
                        "type": "fragment",
                        "settings": {
                            "packets": "1-2",
                            "length": "5-15",
                            "delay": "1-2",
                            "maxSplit": "2-4"
                        }
                    }]
                }
            }
        }]
    });
    let _client = build_app(client_cfg).await;

    let got = tcp_echo_through(socks_port, "127.0.0.1", echo_port, b"tls-fragment-payload")
        .await
        .expect("TLS+fragment e2e failed");
    assert_eq!(got, b"tls-fragment-payload");
    let log_text = fs::read_to_string(&keylog).expect("keylog should exist");
    assert!(
        log_text.contains("SECRET") && log_text.lines().count() >= 3,
        "keylog content unexpected: {log_text}"
    );

    // Wrong pin must fail TLS verification (pin path is enforced).
    let socks_bad = free_port();
    let bad_pin = "00".repeat(32);
    let bad_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_bad,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"address": "127.0.0.1", "port": vless_port, "id": UUID, "encryption": "none"},
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": domain,
                    "pinnedPeerCertSha256": bad_pin,
                    "disableSystemRoot": true
                }
            }
        }]
    });
    let _bad_client = build_app(bad_cfg).await;
    let err = tcp_echo_through(socks_bad, "127.0.0.1", echo_port, b"nope")
        .await
        .err()
        .unwrap_or_else(|| "expected TLS verify failure".to_string());
    assert!(!err.is_empty());

    // finalmask parser accepts noise/salamander and rejects unsupported masks.
    let fm = parse_stream_json(&json!({
        "network": "tcp",
        "finalmask": {
            "udp": [
                {"type": "noise", "settings": {"reset": "1-2", "noise": [{"rand": "4-8", "delay": "1"}]}},
                {"type": "salamander", "settings": {"password": "p@ss", "packetSize": "16-32"}}
            ]
        }
    }))
    .unwrap();
    let fm_spec = fm.finalmask.expect("finalmask parsed");
    assert_eq!(fm_spec.udp.len(), 2);
    let bad_fm = parse_stream_json(&json!({
        "network": "tcp",
        "finalmask": {"tcp": [{"type": "header-custom", "settings": {}}]}
    }));
    assert!(bad_fm.is_err(), "unsupported finalmask should error");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn xhttp_xmux_and_download_settings() {
    let dir = temp_dir("xhttp");
    let domain = "xhttp.test";
    let (cert_path, key_path, pin) = make_cert(&dir, domain);
    let echo_port = spawn_tcp_echo().await;
    let upload_port = free_port();

    let server_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "xhttp-up", "listen": "127.0.0.1", "port": upload_port,
            "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {
                "network": "xhttp", "security": "tls",
                "tlsSettings": {
                    "certificates": [{
                        "certificateFile": cert_path.to_string_lossy(),
                        "keyFile": key_path.to_string_lossy()
                    }],
                    "alpn": ["h2", "http/1.1"]
                },
                "xhttpSettings": {"path": "/xhttp", "host": "x.test", "mode": "packet-up"}
            }
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]
    });
    let _server = build_app(server_cfg).await;

    let socks_port = free_port();
    let client_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"address": "127.0.0.1", "port": upload_port, "id": UUID, "encryption": "none"},
            "streamSettings": {
                "network": "xhttp", "security": "tls",
                "tlsSettings": {
                    "serverName": domain,
                    "pinnedPeerCertSha256": pin,
                    "disableSystemRoot": true,
                    "alpn": ["h2"]
                },
                "xhttpSettings": {
                    "path": "/xhttp", "host": "x.test", "mode": "packet-up",
                    "xmux": {
                        "maxConcurrency": "2-2",
                        "cMaxReuseTimes": "5-5",
                        "hMaxRequestTimes": "10-10",
                        "hMaxReusableSecs": "30-30"
                    },
                    "downloadSettings": {
                        "address": "127.0.0.1",
                        "port": upload_port,
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": domain,
                            "pinnedPeerCertSha256": pin,
                            "disableSystemRoot": true,
                            "alpn": ["http/1.1"]
                        },
                        "xhttpSettings": {"path": "/xhttp", "host": "x.test", "mode": "packet-up"}
                    }
                }
            }
        }]
    });
    let _client = build_app(client_cfg).await;

    for i in 0..3 {
        let payload = format!("xhttp-split-{i}-{}", "x".repeat(256));
        let got = tcp_echo_through(socks_port, "127.0.0.1", echo_port, payload.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("xhttp sequential request {i} failed: {e}"));
        assert_eq!(got, payload.as_bytes());
    }

    let socks_a = socks_connect(socks_port, "127.0.0.1", echo_port).await.unwrap();
    let socks_b = socks_connect(socks_port, "127.0.0.1", echo_port).await.unwrap();
    let task = |mut s: TcpStream, payload: Vec<u8>| async move {
        s.write_all(&payload).await.map_err(|e| e.to_string())?;
        let mut out = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut out))
            .await
            .map_err(|_| "xhttp concurrent read timeout".to_string())?
            .map_err(|e| e.to_string())?;
        Ok::<Vec<u8>, String>(out)
    };
    let pa = vec![b'A'; 4096];
    let pb = vec![b'B'; 8192];
    let (ra, rb) = tokio::join!(task(socks_a, pa.clone()), task(socks_b, pb.clone()));
    assert_eq!(ra.unwrap(), pa);
    assert_eq!(rb.unwrap(), pb);

    // stream-one must reject downloadSettings at parse time.
    let bad = parse_stream_json(&json!({
        "network": "xhttp",
        "security": "tls",
        "xhttpSettings": {
            "path": "/xhttp", "mode": "stream-one",
            "downloadSettings": {"address": "127.0.0.1", "port": 8080, "network": "tcp", "security": "none"}
        }
    }));
    assert!(bad.is_err(), "stream-one + downloadSettings should be rejected");
    // maxConnections and maxConcurrency are mutually exclusive.
    let bad_xmux = parse_stream_json(&json!({
        "network": "xhttp",
        "xhttpSettings": {
            "path": "/xhttp",
            "xmux": {"maxConcurrency": "2-2", "maxConnections": "2-2"}
        }
    }));
    assert!(bad_xmux.is_err(), "maxConcurrency + maxConnections should be rejected");
    let _ = fs::remove_dir_all(&dir);
}

#[derive(Clone)]
struct MockDns {
    port: u16,
    queries: Arc<Mutex<Vec<(String, u16)>>>,
    last_query: Arc<Mutex<Option<Vec<u8>>>>,
    ips: Arc<Mutex<Vec<Ipv4Addr>>>,
    delay_ms: Arc<AtomicU64>,
    enabled: Arc<AtomicBool>,
    ttl: Arc<AtomicU32>,
}

async fn spawn_mock_dns(ips: &[Ipv4Addr], ttl: u32) -> MockDns {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let mock = MockDns {
        port,
        queries: Arc::new(Mutex::new(Vec::new())),
        last_query: Arc::new(Mutex::new(None)),
        ips: Arc::new(Mutex::new(ips.to_vec())),
        delay_ms: Arc::new(AtomicU64::new(0)),
        enabled: Arc::new(AtomicBool::new(true)),
        ttl: Arc::new(AtomicU32::new(ttl)),
    };
    let m = mock.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (n, from) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            let query = buf[..n].to_vec();
            let Some(qend) = dns_question_end(&query) else {
                continue;
            };
            let name = dns_query_name(&query);
            let qtype = u16::from_be_bytes([query[qend - 4], query[qend - 3]]);
            m.queries.lock().unwrap().push((name, qtype));
            *m.last_query.lock().unwrap() = Some(query.clone());
            if !m.enabled.load(Ordering::Relaxed) {
                continue;
            }
            let delay = m.delay_ms.load(Ordering::Relaxed);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if !m.enabled.load(Ordering::Relaxed) {
                continue;
            }
            let answer_ips = m.ips.lock().unwrap().clone();
            let ttl_now = m.ttl.load(Ordering::Relaxed);
            let ancount = if qtype == 1 { answer_ips.len() } else { 0 };
            let mut resp = Vec::new();
            resp.extend_from_slice(&query[0..2]);
            resp.extend_from_slice(&0x8180u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&(ancount as u16).to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&query[12..qend]);
            if qtype == 1 {
                for ip in answer_ips {
                    resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
                    resp.extend_from_slice(&ttl_now.to_be_bytes());
                    resp.extend_from_slice(&[0, 4]);
                    resp.extend_from_slice(&ip.octets());
                }
            }
            let _ = sock.send_to(&resp, from).await;
        }
    });
    mock
}

fn dns_server_value(port: u16, extra: serde_json::Value) -> serde_json::Value {
    let mut v = json!({"address": "127.0.0.1", "port": port});
    if let (Some(dst), Some(src)) = (v.as_object_mut(), extra.as_object()) {
        for (k, val) in src {
            dst.insert(k.clone(), val.clone());
        }
    }
    v
}

fn dns_resolver(servers: serde_json::Value, global: serde_json::Value) -> Arc<DnsResolver> {
    let mut cfg = global.as_object().cloned().unwrap_or_default();
    cfg.insert("servers".to_string(), servers);
    DnsResolver::from_config(&serde_json::Value::Object(cfg), &json!({}))
        .expect("dns config parse")
}

async fn dns_resolve(
    servers: serde_json::Value,
    domain: &str,
    global: serde_json::Value,
) -> Result<Vec<IpAddr>, String> {
    let resolver = dns_resolver(servers, global);
    resolver.resolve(domain, 53, None).await
}

fn ip4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_filters_ecs_strategy_and_hosts() {
    let mock = spawn_mock_dns(
        &[
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(10, 0, 0, 3),
        ],
        60,
    )
    .await;
    let one = json!([dns_server_value(mock.port, json!({"expectedIPs": ["10.0.0.2"]}))]);
    assert_eq!(
        dns_resolve(one, "filter.test", json!({"disableCache": true}))
            .await
            .unwrap(),
        vec![ip4(10, 0, 0, 2)]
    );
    let alias = json!([dns_server_value(mock.port, json!({"expectIPs": ["10.0.0.2"]}))]);
    assert_eq!(
        dns_resolve(alias, "filter.test", json!({"disableCache": true}))
            .await
            .unwrap(),
        vec![ip4(10, 0, 0, 2)]
    );
    let prior = json!([dns_server_value(mock.port, json!({"expectedIPs": ["*", "10.0.0.2"]}))]);
    assert_eq!(
        dns_resolve(prior, "filter.test", json!({"disableCache": true}))
            .await
            .unwrap(),
        vec![ip4(10, 0, 0, 2)]
    );
    let unexpect = json!([dns_server_value(mock.port, json!({"unexpectedIPs": ["10.0.0.2"]}))]);
    assert_eq!(
        dns_resolve(unexpect, "filter.test", json!({"disableCache": true}))
            .await
            .unwrap(),
        vec![ip4(10, 0, 0, 1), ip4(10, 0, 0, 3)]
    );
    let unprior = json!([dns_server_value(mock.port, json!({"unexpectedIPs": ["*", "10.0.0.2"]}))]);
    assert_eq!(
        dns_resolve(unprior, "filter.test", json!({"disableCache": true}))
            .await
            .unwrap(),
        vec![ip4(10, 0, 0, 1), ip4(10, 0, 0, 3)]
    );

    // ECS option encoding (IPv4 /24) is sent when clientIp is configured.
    let ecs_server = json!([dns_server_value(mock.port, json!({"clientIp": "1.2.3.4"}))]);
    dns_resolve(ecs_server, "ecs.test", json!({"disableCache": true}))
        .await
        .unwrap();
    let last = mock.last_query.lock().unwrap().clone().expect("query seen");
    let ecs = [0u8, 8, 0, 7, 0, 1, 24, 0, 1, 2, 3];
    assert!(
        last.windows(ecs.len()).any(|w| w == ecs),
        "ECS option missing from query: {last:?}"
    );

    // Per-server queryStrategy narrows which query types are sent.
    mock.queries.lock().unwrap().clear();
    let qs_server = json!([dns_server_value(
        mock.port,
        json!({"queryStrategy": "UseIPv4"})
    )]);
    dns_resolve(qs_server, "qs.test", json!({"disableCache": true, "queryStrategy": "UseIPv6"}))
        .await
        .unwrap();
    let qs_log = mock.queries.lock().unwrap().clone();
    assert!(!qs_log.is_empty(), "query log empty");
    assert!(
        qs_log.iter().all(|(_, t)| *t == 1),
        "UseIPv4 server should only send A queries: {qs_log:?}"
    );

    // Hosts: domain replacement goes to upstream, entries default to full match.
    let hosts_cfg = json!({
        "disableCache": true,
        "hosts": {"alias.test": "host.test", "exact.test": "127.0.0.1"},
        "servers": [dns_server_value(mock.port, json!({}))]
    });
    let resolver = DnsResolver::from_config(&hosts_cfg, &json!({})).unwrap();
    let all = vec![ip4(10, 0, 0, 1), ip4(10, 0, 0, 2), ip4(10, 0, 0, 3)];
    assert_eq!(
        resolver.resolve("alias.test", 53, None).await.unwrap(),
        all
    );
    assert_eq!(
        mock.queries.lock().unwrap().last().unwrap().0,
        "host.test"
    );
    assert_eq!(
        resolver.resolve("exact.test", 53, None).await.unwrap(),
        vec![ip4(127, 0, 0, 1)]
    );
    assert_eq!(
        resolver.resolve("sub.exact.test", 53, None).await.unwrap(),
        all
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_final_fallback_parallel_and_timeout() {
    let a = spawn_mock_dns(&[Ipv4Addr::new(10, 1, 1, 1)], 60).await;
    let b = spawn_mock_dns(&[Ipv4Addr::new(10, 1, 1, 2)], 60).await;

    // finalQuery success stops before later servers.
    let r = json!([
        dns_server_value(a.port, json!({"domains": ["final.test"], "finalQuery": true})),
        dns_server_value(b.port, json!({}))
    ]);
    assert_eq!(
        dns_resolve(r, "final.test", json!({"disableCache": true}))
            .await
            .unwrap(),
        vec![ip4(10, 1, 1, 1)]
    );
    assert!(b.queries.lock().unwrap().is_empty());

    // finalQuery failure does not fall back.
    a.enabled.store(false, Ordering::Relaxed);
    a.queries.lock().unwrap().clear();
    b.queries.lock().unwrap().clear();
    let r = json!([
        dns_server_value(a.port, json!({"domains": ["final.test"], "finalQuery": true, "timeoutMs": 120})),
        dns_server_value(b.port, json!({}))
    ]);
    assert!(dns_resolve(r, "final.test", json!({"disableCache": true}))
        .await
        .is_err());
    assert!(b.queries.lock().unwrap().is_empty());

    // disableFallbackIfMatch: matched server failure does not use fallback,
    // unmatched domain still falls back.
    let r = json!([
        dns_server_value(a.port, json!({"domains": ["match.test"], "timeoutMs": 120})),
        dns_server_value(b.port, json!({}))
    ]);
    let cfg = json!({"disableCache": true, "disableFallbackIfMatch": true});
    assert!(dns_resolve(r.clone(), "match.test", cfg.clone()).await.is_err());
    assert!(b.queries.lock().unwrap().is_empty());
    assert_eq!(
        dns_resolve(r, "other.test", cfg).await.unwrap(),
        vec![ip4(10, 1, 1, 2)]
    );

    // disableFallback uses first server when no domain matched.
    a.enabled.store(true, Ordering::Relaxed);
    b.queries.lock().unwrap().clear();
    let r = json!([
        dns_server_value(a.port, json!({"domains": ["only.test"]})),
        dns_server_value(b.port, json!({}))
    ]);
    assert_eq!(
        dns_resolve(r, "nomatch.test", json!({"disableCache": true, "disableFallback": true}))
            .await
            .unwrap(),
        vec![ip4(10, 1, 1, 1)]
    );
    assert!(b.queries.lock().unwrap().is_empty());

    // Serial timeout falls back to next server.
    let slow = spawn_mock_dns(&[Ipv4Addr::new(10, 2, 2, 2)], 60).await;
    slow.enabled.store(false, Ordering::Relaxed);
    let fast = spawn_mock_dns(&[Ipv4Addr::new(10, 2, 2, 3)], 60).await;
    let r = json!([
        dns_server_value(slow.port, json!({"timeoutMs": 120})),
        dns_server_value(fast.port, json!({}))
    ]);
    let started = Instant::now();
    let got = dns_resolve(r, "timeout.test", json!({"disableCache": true}))
        .await
        .unwrap();
    assert_eq!(got, vec![ip4(10, 2, 2, 3)]);
    assert!(started.elapsed() >= Duration::from_millis(80));

    // Parallel query returns the fastest result within the priority group.
    let slow = spawn_mock_dns(&[Ipv4Addr::new(10, 3, 3, 1)], 60).await;
    slow.delay_ms.store(600, Ordering::Relaxed);
    let fast = spawn_mock_dns(&[Ipv4Addr::new(10, 3, 3, 2)], 60).await;
    let r = json!([
        dns_server_value(slow.port, json!({"tag": "p1"})),
        dns_server_value(fast.port, json!({"tag": "p1"}))
    ]);
    let started = Instant::now();
    let got = dns_resolve(r, "parallel.test", json!({"disableCache": true, "enableParallelQuery": true}))
        .await
        .unwrap();
    assert_eq!(got, vec![ip4(10, 3, 3, 2)]);
    assert!(
        started.elapsed() < Duration::from_millis(450),
        "parallel query waited for slow server: {:?}",
        started.elapsed()
    );

    // Different policies form ordered groups; earlier group wins.
    let slow = spawn_mock_dns(&[Ipv4Addr::new(10, 4, 4, 1)], 60).await;
    slow.delay_ms.store(250, Ordering::Relaxed);
    let fast = spawn_mock_dns(&[Ipv4Addr::new(10, 4, 4, 2)], 60).await;
    let r = json!([
        dns_server_value(slow.port, json!({"tag": "g1"})),
        dns_server_value(fast.port, json!({"tag": "g2"}))
    ]);
    let started = Instant::now();
    let got = dns_resolve(r, "groups.test", json!({"disableCache": true, "enableParallelQuery": true}))
        .await
        .unwrap();
    assert_eq!(got, vec![ip4(10, 4, 4, 1)]);
    assert!(started.elapsed() >= Duration::from_millis(200));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_cache_hit_stale_expired_and_overrides() {
    // Fresh cache hit suppresses upstream query.
    let mock = spawn_mock_dns(&[Ipv4Addr::new(10, 5, 5, 1)], 30).await;
    let server = json!([dns_server_value(mock.port, json!({}))]);
    let resolver = dns_resolver(server, json!({"serveStale": false}));
    assert_eq!(
        resolver.resolve("fresh.test", 53, None).await.unwrap(),
        vec![ip4(10, 5, 5, 1)]
    );
    let first_q = mock.queries.lock().unwrap().len();
    assert!(first_q > 0);
    assert_eq!(
        resolver.resolve("fresh.test", 53, None).await.unwrap(),
        vec![ip4(10, 5, 5, 1)]
    );
    assert_eq!(mock.queries.lock().unwrap().len(), first_q);

    // serveStale returns expired entry immediately when within serveExpiredTTL.
    let mock = spawn_mock_dns(&[Ipv4Addr::new(10, 5, 6, 1)], 1).await;
    let server = json!([dns_server_value(mock.port, json!({"timeoutMs": 150}))]);
    let resolver = dns_resolver(server, json!({"serveStale": true, "serveExpiredTTL": 5}));
    assert_eq!(
        resolver.resolve("stale.test", 53, None).await.unwrap(),
        vec![ip4(10, 5, 6, 1)]
    );
    mock.enabled.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let started = Instant::now();
    assert_eq!(
        resolver.resolve("stale.test", 53, None).await.unwrap(),
        vec![ip4(10, 5, 6, 1)]
    );
    assert!(started.elapsed() < Duration::from_millis(120), "stale response was not immediate");

    // Expired beyond serveExpiredTTL is not served.
    let mock = spawn_mock_dns(&[Ipv4Addr::new(10, 5, 7, 1)], 1).await;
    let server = json!([dns_server_value(mock.port, json!({"timeoutMs": 100}))]);
    let resolver = dns_resolver(server, json!({"serveStale": true, "serveExpiredTTL": 1}));
    resolver.resolve("expired.test", 53, None).await.unwrap();
    mock.enabled.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(2300)).await;
    assert!(resolver.resolve("expired.test", 53, None).await.is_err());

    // serveStale disabled globally means stale entry is not used.
    let mock = spawn_mock_dns(&[Ipv4Addr::new(10, 5, 8, 1)], 1).await;
    let server = json!([dns_server_value(mock.port, json!({"timeoutMs": 100}))]);
    let resolver = dns_resolver(server, json!({}));
    resolver.resolve("nostale.test", 53, None).await.unwrap();
    mock.enabled.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(resolver.resolve("nostale.test", 53, None).await.is_err());

    // Per-server serveStale overrides global false.
    let mock = spawn_mock_dns(&[Ipv4Addr::new(10, 5, 9, 1)], 1).await;
    let server = json!([dns_server_value(mock.port, json!({"timeoutMs": 100, "serveStale": true}))]);
    let resolver = dns_resolver(server, json!({}));
    resolver.resolve("perstale.test", 53, None).await.unwrap();
    mock.enabled.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let started = Instant::now();
    assert_eq!(
        resolver.resolve("perstale.test", 53, None).await.unwrap(),
        vec![ip4(10, 5, 9, 1)]
    );
    assert!(started.elapsed() < Duration::from_millis(120));

    // Per-server disableCache forces a second upstream query.
    let mock = spawn_mock_dns(&[Ipv4Addr::new(10, 5, 10, 1)], 30).await;
    let server = json!([dns_server_value(mock.port, json!({"disableCache": true}))]);
    let resolver = dns_resolver(server, json!({}));
    resolver.resolve("nocache.test", 53, None).await.unwrap();
    let first_q = mock.queries.lock().unwrap().len();
    assert!(first_q > 0);
    resolver.resolve("nocache.test", 53, None).await.unwrap();
    assert!(mock.queries.lock().unwrap().len() > first_q);
}

async fn spawn_half_close_server() -> (u16, tokio::sync::oneshot::Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let _ = s.write_all(b"half").await;
        let _ = s.shutdown().await;
        let mut buf = [0u8; 256];
        let _ = s.read(&mut buf).await;
        let _ = tx.send(());
        tokio::time::sleep(Duration::from_secs(10)).await;
    });
    (port, rx)
}

async fn spawn_sticky_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_timeouts_and_buffer_size_e2e() {
    let echo_port = spawn_tcp_echo().await;
    let (half_port, half_closed) = spawn_half_close_server().await;
    let sticky_port = spawn_sticky_server().await;
    let socks_port = free_port();
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        "policy": {
            "levels": {
                "0": {"handshake": 10, "connIdle": 1, "uplinkOnly": 2, "downlinkOnly": 2, "bufferSize": 64}
            }
        }
    });
    let _app = build_app(cfg).await;

    // connIdle closes an idle established connection after ~1s.
    let mut s = socks_connect(socks_port, "127.0.0.1", echo_port).await.unwrap();
    s.write_all(b"hello").await.unwrap();
    let mut echoed = [0u8; 5];
    s.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"hello");
    let started = Instant::now();
    let mut b = [0u8; 1];
    let res = tokio::time::timeout(Duration::from_secs(5), s.read(&mut b)).await;
    let elapsed = started.elapsed();
    assert!(res.is_ok(), "connIdle did not close idle connection");
    assert!(
        elapsed >= Duration::from_millis(600) && elapsed < Duration::from_secs(4),
        "connIdle elapsed {elapsed:?}"
    );

    // Server FIN (client read side EOF only) waits uplinkOnly=2s.
    let mut s = socks_connect(socks_port, "127.0.0.1", half_port).await.unwrap();
    let mut first = [0u8; 4];
    s.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"half");
    let started = Instant::now();
    let res = tokio::time::timeout(Duration::from_secs(6), half_closed).await;
    let elapsed = started.elapsed();
    assert!(res.is_ok() && res.unwrap().is_ok(), "uplinkOnly did not close connection");
    assert!(
        elapsed >= Duration::from_millis(1500) && elapsed < Duration::from_secs(5),
        "uplinkOnly elapsed {elapsed:?}"
    );
    drop(s);

    // Client half-close waits downlinkOnly=2s while server stays open.
    let mut s = socks_connect(socks_port, "127.0.0.1", sticky_port).await.unwrap();
    s.shutdown().await.unwrap();
    let started = Instant::now();
    let res = tokio::time::timeout(Duration::from_secs(6), s.read(&mut b)).await;
    let elapsed = started.elapsed();
    assert!(res.is_ok(), "downlinkOnly did not close connection");
    assert!(
        elapsed >= Duration::from_millis(1500) && elapsed < Duration::from_secs(5),
        "downlinkOnly elapsed {elapsed:?}"
    );

    // Larger payload still echoes correctly with a small configured relay buffer.
    let s = socks_connect(socks_port, "127.0.0.1", echo_port).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    let payload = vec![b'Z'; 128 * 1024];
    let expect = payload.clone();
    let writer = tokio::spawn(async move {
        wr.write_all(&payload).await.unwrap();
        let _ = wr.shutdown().await;
    });
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), rd.read_to_end(&mut got))
        .await
        .expect("bufferSize echo timeout")
        .unwrap();
    writer.await.unwrap();
    assert_eq!(got, expect);
}

async fn free_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mkcp_finalmask_noise_and_salamander_e2e() {
    let echo_port = spawn_tcp_echo().await;
    let kcp_port = free_udp_port().await;
    let finalmask = json!({
        "udp": [
            {
                "type": "noise",
                "settings": {
                    "reset": "30-60",
                    "noise": [
                        {"rand": "4-8", "delay": "0-0"},
                        {"packet": "bm9pc2U=", "delay": "0-0"}
                    ]
                }
            },
            {
                "type": "salamander",
                "settings": {"password": "kcp-test-psk"}
            }
        ]
    });
    let server_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "kcp-in", "listen": "127.0.0.1", "port": kcp_port,
            "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {
                "network": "mkcp",
                "security": "none",
                "kcpSettings": {"mtu": 1200, "tti": 20, "uplinkCapacity": 10, "downlinkCapacity": 20},
                "finalmask": finalmask
            }
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]
    });
    let _server = build_app(server_cfg).await;

    let socks_port = free_port();
    let client_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"address": "127.0.0.1", "port": kcp_port, "id": UUID, "encryption": "none"},
            "streamSettings": {
                "network": "mkcp",
                "security": "none",
                "kcpSettings": {"mtu": 1200, "tti": 20, "uplinkCapacity": 10, "downlinkCapacity": 20},
                "finalmask": finalmask
            }
        }]
    });
    let _client = build_app(client_cfg).await;

    let mut last_err = String::new();
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        match tcp_echo_through(socks_port, "127.0.0.1", echo_port, b"kcp-noise-salamander").await {
            Ok(v) if v == b"kcp-noise-salamander" => return,
            Ok(v) => last_err = format!("unexpected echo {v:?}"),
            Err(e) => last_err = e,
        }
    }
    panic!("mKCP noise+salamander echo failed: {last_err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loopback_preserves_origin_user_and_context() {
    let echo_port = spawn_tcp_echo().await;
    let vless_port = free_port();
    let server_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "vless-in", "listen": "127.0.0.1", "port": vless_port,
            "protocol": "vless",
            "settings": {"clients": [{"id": UUID, "email": "alice@test"}], "decryption": "none"}
        }],
        "outbounds": [
            {"tag": "block", "protocol": "blackhole", "settings": {}},
            {"tag": "free", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}},
            {"tag": "loop", "protocol": "loopback", "settings": {"inboundTag": "loop-after"}}
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["vless-in"], "outboundTag": "loop"},
                {"type": "field", "inboundTag": ["loop-after"], "user": ["alice@test"], "outboundTag": "free"}
            ]
        }
    });
    let _server = build_app(server_cfg).await;

    let socks_port = free_port();
    let client_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"address": "127.0.0.1", "port": vless_port, "id": UUID, "encryption": "none"}
        }]
    });
    let _client = build_app(client_cfg).await;

    let got = tcp_echo_through(socks_port, "127.0.0.1", echo_port, b"loopback-echo")
        .await
        .expect("loopback route should preserve user and inbound context");
    assert_eq!(got, b"loopback-echo");
}

async fn spawn_http_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    match s.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buf);
                let first = text.lines().next().unwrap_or("");
                let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = format!("PATH:{path}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    port
}

async fn read_http_response(port: u16, request: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf))
        .await
        .expect("http response timeout")
        .unwrap();
    String::from_utf8_lossy(&buf).to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_inbound_allow_transparent_and_realm() {
    let origin_port = spawn_http_origin().await;

    // Normal mode: absolute-form works, origin-form is rejected with close headers.
    let http_port = free_port();
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "http-in", "listen": "127.0.0.1", "port": http_port,
            "protocol": "http", "settings": {}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    });
    let _app = build_app(cfg).await;
    let resp = read_http_response(
        http_port,
        &format!(
            "GET http://127.0.0.1:{origin_port}/abs HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(resp.contains("200 OK") && resp.contains("PATH:/abs"), "resp: {resp}");

    let resp = read_http_response(
        http_port,
        &format!(
            "GET /reject HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp: {resp}");
    assert!(resp.contains("Proxy-Connection: close"), "resp: {resp}");
    assert!(resp.contains("Connection: close"), "resp: {resp}");

    // allowTransparent forwards origin-form requests using Host header.
    let trans_port = free_port();
    let trans_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "http-in", "listen": "127.0.0.1", "port": trans_port,
            "protocol": "http", "settings": {"allowTransparent": true}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    });
    let _trans_app = build_app(trans_cfg).await;
    let resp = read_http_response(
        trans_port,
        &format!(
            "GET /trans HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(resp.contains("200 OK") && resp.contains("PATH:/trans"), "resp: {resp}");

    // Authentication failure uses Go-compatible proxy realm.
    let auth_port = free_port();
    let auth_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "http-in", "listen": "127.0.0.1", "port": auth_port,
            "protocol": "http", "settings": {"users": [{"user": "u", "pass": "p"}]}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    });
    let _auth_app = build_app(auth_cfg).await;
    let resp = read_http_response(
        auth_port,
        &format!(
            "GET http://127.0.0.1:{origin_port}/auth HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 407"), "resp: {resp}");
    assert!(resp.contains("Proxy-Authenticate: Basic realm=\"proxy\""), "resp: {resp}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_trusted_xff_peer_routing() {
    let echo_port = spawn_tcp_echo().await;
    let ws_port = free_port();
    let server_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "ws-in", "listen": "127.0.0.1", "port": ws_port,
            "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {
                "network": "ws",
                "security": "none",
                "wsSettings": {"path": "/ws"},
                "sockopt": {"trustedXForwardedFor": ["X-Trusted-CDN"]}
            }
        }],
        "outbounds": [
            {"tag": "block", "protocol": "blackhole", "settings": {}},
            {"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}
        ],
        "routing": {
            "rules": [
                {"type": "field", "source": ["203.0.113.0/24"], "outboundTag": "direct"}
            ]
        }
    });
    let _server = build_app(server_cfg).await;

    let socks_port = free_port();
    let good_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"address": "127.0.0.1", "port": ws_port, "id": UUID, "encryption": "none"},
            "streamSettings": {
                "network": "ws",
                "security": "none",
                "wsSettings": {
                    "path": "/ws",
                    "headers": {
                        "X-Forwarded-For": "203.0.113.9",
                        "X-Trusted-CDN": "edge-test"
                    }
                }
            }
        }]
    });
    let _good = build_app(good_cfg).await;
    let got = tcp_echo_through(socks_port, "127.0.0.1", echo_port, b"xff-trusted")
        .await
        .expect("trusted XFF should route to direct");
    assert_eq!(got, b"xff-trusted");

    // Without trusted header the effective peer remains 127.0.0.1 -> blocked.
    let socks_bad = free_port();
    let bad_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_bad,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"address": "127.0.0.1", "port": ws_port, "id": UUID, "encryption": "none"},
            "streamSettings": {
                "network": "ws",
                "security": "none",
                "wsSettings": {
                    "path": "/ws",
                    "headers": {"X-Forwarded-For": "203.0.113.9"}
                }
            }
        }]
    });
    let _bad = build_app(bad_cfg).await;
    assert!(
        tcp_echo_through(socks_bad, "127.0.0.1", echo_port, b"xff-untrusted")
            .await
            .is_err(),
        "untrusted XFF must not override peer address"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shadowsocks_and_freedom_udp_outbound_env() {
    let echo_udp = spawn_udp_echo().await;
    let echo_tcp = spawn_tcp_echo().await;

    // Shadowsocks server with both TCP and UDP inbound.
    let ss_port = free_port();
    let server_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "ss-in", "listen": "127.0.0.1", "port": ss_port,
            "protocol": "shadowsocks",
            "settings": {"method": "aes-128-gcm", "password": "ss-password-123", "network": "tcp,udp"}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]
    });
    let _server = build_app(server_cfg).await;

    let socks_port = free_port();
    let client_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": true}
        }],
        "outbounds": [{
            "tag": "ss-out", "protocol": "shadowsocks",
            "sendThrough": "127.0.0.1",
            "settings": {
                "address": "127.0.0.1", "port": ss_port,
                "method": "aes-128-gcm", "password": "ss-password-123"
            },
            "streamSettings": {
                "sockopt": {
                    "customSockopt": [
                        {"system": "linux", "network": "tcp4", "level": "6", "opt": "1", "type": "int", "value": "1"}
                    ]
                }
            }
        }]
    });
    let _client = build_app(client_cfg).await;
    let udp_resp = socks_udp_query(socks_port, Ipv4Addr::LOCALHOST, echo_udp, b"ss-udp")
        .await
        .expect("shadowsocks UDP outbound failed");
    assert_eq!(udp_resp, b"UDP-OK:ss-udp");
    let tcp_resp = tcp_echo_through(socks_port, "127.0.0.1", echo_tcp, b"ss-tcp")
        .await
        .expect("shadowsocks TCP outbound failed");
    assert_eq!(tcp_resp, b"ss-tcp");

    // Freedom UDP with sendThrough binding goes through unified DialEnv.
    let socks_free = free_port();
    let free_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_free,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": true}
        }],
        "outbounds": [{
            "tag": "direct", "protocol": "freedom",
            "sendThrough": "127.0.0.1",
            "settings": {}
        }]
    });
    let _free = build_app(free_cfg).await;
    let free_resp = socks_udp_query(socks_free, Ipv4Addr::LOCALHOST, echo_udp, b"free-udp")
        .await
        .expect("freedom UDP with sendThrough failed");
    assert_eq!(free_resp, b"UDP-OK:free-udp");
}

async fn http_get_raw(port: u16, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf))
        .await
        .expect("metrics response timeout")
        .unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

async fn http_request_raw(port: u16, raw: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf))
        .await
        .expect("http response timeout")
        .unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_http_and_tag_only_route() {
    let echo_port = spawn_tcp_echo().await;
    let socks_port = free_port();
    let metrics_port = free_port();
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        "policy": {
            "system": {
                "statsInboundUplink": true, "statsInboundDownlink": true,
                "statsOutboundUplink": true, "statsOutboundDownlink": true
            }
        },
        "metrics": {"listen": format!("127.0.0.1:{metrics_port}")}
    });
    let app = build_app(cfg).await;
    let metrics_handle = xray_rs::metrics::start(app.clone())
        .await
        .unwrap()
        .expect("metrics listener handle");
    let got = tcp_echo_through(socks_port, "127.0.0.1", echo_port, b"metrics-payload")
        .await
        .unwrap();
    assert_eq!(got, b"metrics-payload");
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (status, body) = http_get_raw(metrics_port, "/debug/vars").await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).expect("debug vars json");
    assert!(v["cmdline"].is_array());
    assert!(v["observatory"].is_null());
    let stats = &v["stats"];
    assert!(
        stats["inbound"]["socks-in"]["uplink"].as_i64().unwrap_or(0) > 0,
        "stats missing inbound uplink: {stats}"
    );
    assert!(
        stats["inbound"]["socks-in"]["downlink"].as_i64().unwrap_or(0) > 0,
        "stats missing inbound downlink: {stats}"
    );
    assert!(
        stats["outbound"]["direct"]["uplink"].as_i64().unwrap_or(0) > 0,
        "stats missing outbound uplink: {stats}"
    );
    let (status, _) = http_get_raw(metrics_port, "/debug/pprof/").await;
    assert_eq!(status, 200);
    let (status, _) = http_get_raw(metrics_port, "/not-found").await;
    assert_eq!(status, 404);
    let (status, _) = http_request_raw(
        metrics_port,
        "POST /debug/vars HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 405);
    metrics_handle.abort();

    // Tag-only metrics is served through routing without a listen address.
    let http_port = free_port();
    let tag_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "http-in", "listen": "127.0.0.1", "port": http_port,
            "protocol": "http", "settings": {}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["http-in"], "outboundTag": "metrics"}
            ]
        },
        "metrics": {"tag": "metrics"}
    });
    let app = build_app(tag_cfg).await;
    let handle = xray_rs::metrics::start(app).await.unwrap();
    assert!(handle.is_none(), "tag-only metrics should not open a listener");
    let (status, body) =
        http_get_raw(http_port, "/debug/vars").await;
    // origin-form via HTTP inbound is rejected unless allowTransparent; use absolute-form.
    assert_eq!(status, 400, "unexpected response: {body}");
    let (status, body) = http_request_raw(
        http_port,
        "GET http://example.com/debug/vars HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200, "tag-only metrics body: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).expect("tag metrics json");
    assert!(v["stats"]["inbound"].is_object());
    assert!(v["observatory"].is_null());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observatory_service_grpc_status() {
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_port = probe.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = probe.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = s.shutdown().await;
            });
        }
    });
    let api_port = free_port();
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [],
        "outbounds": [
            {"tag": "good", "protocol": "freedom", "settings": {}},
            {"tag": "bad", "protocol": "blackhole", "settings": {}}
        ],
        "api": {
            "tag": "api",
            "listen": format!("127.0.0.1:{api_port}"),
            "services": ["ObservatoryService"]
        },
        "observatory": {
            "subjectSelector": ["good", "bad"],
            "probeURL": format!("http://127.0.0.1:{probe_port}/probe"),
            "probeInterval": "200ms",
            "enableConcurrency": true
        }
    });
    let app = build_app(cfg).await;
    let api_handle = xray_rs::api::start_api(app).await.unwrap();
    let mut client = xray_rs::pb::xray::core::app::observatory::command::observatory_service_client::ObservatoryServiceClient::connect(
        format!("http://127.0.0.1:{api_port}"),
    )
    .await
    .expect("connect ObservatoryService");
    let mut alive = false;
    let mut last = String::new();
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        match client
            .get_outbound_status(
                xray_rs::pb::xray::core::app::observatory::command::GetOutboundStatusRequest {},
            )
            .await
        {
            Ok(resp) => {
                let statuses = resp
                    .into_inner()
                    .status
                    .map(|s| s.status)
                    .unwrap_or_default();
                if let Some(good) = statuses.iter().find(|s| s.outbound_tag == "good") {
                    if good.alive {
                        alive = true;
                        break;
                    }
                    last = format!("good status: {good:?}");
                } else {
                    last = format!("statuses: {statuses:?}");
                }
            }
            Err(e) => last = format!("rpc error: {e}"),
        }
    }
    api_handle.abort();
    assert!(alive, "ObservatoryService never reported good outbound alive: {last}");
}


#[test]
fn sockopt_tproxy_and_custom_sockopt_parse() {
    let spec = parse_stream_json(&json!({
        "network": "tcp",
        "sockopt": {
            "tproxy": "tproxy",
            "trustedXForwardedFor": ["X-Trusted"],
            "customSockopt": [
                {"system": "linux", "network": "tcp4", "level": "6", "opt": "1", "type": "int", "value": "1"},
                {"system": "", "network": "udp", "level": "17", "opt": "25", "type": "str", "value": "x"}
            ]
        }
    }))
    .unwrap();
    let so = spec.sockopt.expect("sockopt parsed");
    assert_eq!(so.tproxy, "tproxy");
    assert_eq!(so.trusted_x_forwarded_for, vec!["X-Trusted".to_string()]);
    assert_eq!(so.custom_sockopt.len(), 2);
    assert_eq!(so.custom_sockopt[0].system, "linux");
    assert_eq!(so.custom_sockopt[0].network, "tcp4");
    assert_eq!(so.custom_sockopt[0].level, "6");
    assert_eq!(so.custom_sockopt[0].kind, "int");
    assert_eq!(so.custom_sockopt[1].network, "udp");
    assert_eq!(so.custom_sockopt[1].kind, "str");

    // customSockopt alone must mark sockopt present.
    let spec = parse_stream_json(&json!({
        "network": "tcp",
        "sockopt": {"customSockopt": [
            {"system": "linux", "network": "tcp4", "opt": "1", "type": "int", "value": "1"}
        ]}
    }))
    .unwrap();
    assert!(spec.sockopt.is_some(), "customSockopt-only sockopt dropped");

    let spec = parse_stream_json(&json!({
        "network": "tcp",
        "sockopt": {"tcpFastOpen": false}
    }))
    .unwrap();
    assert_eq!(spec.sockopt.unwrap().tcp_fast_open, -1);
    let spec = parse_stream_json(&json!({
        "network": "tcp",
        "sockopt": {"tcpFastOpen": true}
    }))
    .unwrap();
    assert_eq!(spec.sockopt.unwrap().tcp_fast_open, 256);
    let spec = parse_stream_json(&json!({
        "network": "tcp",
        "sockopt": {"tcpFastOpen": 16}
    }))
    .unwrap();
    assert_eq!(spec.sockopt.unwrap().tcp_fast_open, 16);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_sockopt_invalid_nonfatal_and_valid_apply() {
    let echo_port = spawn_tcp_echo().await;

    let bad_socks = free_port();
    let bad_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": bad_socks,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [{
            "tag": "direct", "protocol": "freedom",
            "streamSettings": {"sockopt": {"customSockopt": [
                {"system": "", "network": "tcp", "level": "6", "opt": "1", "type": "bogus", "value": "1"}
            ]}},
            "settings": {"finalRules": [{"action": "allow"}]}
        }]
    });
    let _bad = build_app(bad_cfg).await;
    let got = tcp_echo_through(bad_socks, "127.0.0.1", echo_port, b"bad-sockopt")
        .await
        .expect("unknown customSockopt must log and continue like Go");
    assert_eq!(got, b"bad-sockopt");

    let bad_opt_socks = free_port();
    let bad_opt_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": bad_opt_socks,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [{
            "tag": "direct", "protocol": "freedom",
            "streamSettings": {"sockopt": {"customSockopt": [
                {"system": "", "network": "tcp", "level": "6", "opt": "", "type": "int", "value": "1"}
            ]}},
            "settings": {"finalRules": [{"action": "allow"}]}
        }]
    });
    let _bad_opt = build_app(bad_opt_cfg).await;
    let got = tcp_echo_through(bad_opt_socks, "127.0.0.1", echo_port, b"bad-opt")
        .await
        .expect("empty customSockopt opt must log and continue like Go");
    assert_eq!(got, b"bad-opt");

    let good_socks = free_port();
    let good_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": good_socks,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [{
            "tag": "direct", "protocol": "freedom",
            "streamSettings": {"sockopt": {
                "tcpFastOpen": true,
                "tcpKeepAliveInterval": 15,
                "tcpKeepAliveIdle": 30,
                "customSockopt": [
                    {"system": "linux", "network": "tcp4", "level": "6", "opt": "1", "type": "int", "value": "1"},
                    {"system": "linux", "network": "tcp4", "level": "6", "opt": "13", "type": "str", "value": "reno"}
                ]
            }},
            "settings": {"finalRules": [{"action": "allow"}]}
        }]
    });
    let _good = build_app(good_cfg).await;
    let got = tcp_echo_through(good_socks, "127.0.0.1", echo_port, b"good-sockopt")
        .await
        .expect("valid sockopt config should dial");
    assert_eq!(got, b"good-sockopt");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loopback_sniffing_routes_http_domain() {
    let echo_port = spawn_tcp_echo().await;
    let socks_port = free_port();
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [
            {"tag": "block", "protocol": "blackhole", "settings": {}},
            {"tag": "free", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}},
            {
                "tag": "loop",
                "protocol": "loopback",
                "settings": {
                    "inboundTag": "loop-sniff",
                    "sniffing": {
                        "enabled": true,
                        "destOverride": ["http"],
                        "routeOnly": true
                    }
                }
            }
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["socks-in"], "outboundTag": "loop"},
                {
                    "type": "field",
                    "inboundTag": ["loop-sniff"],
                    "domain": ["full:loop-sniff.test"],
                    "outboundTag": "free"
                },
                {"type": "field", "inboundTag": ["loop-sniff"], "outboundTag": "block"}
            ]
        }
    });
    let _app = build_app(cfg).await;

    let request = b"GET /sniff HTTP/1.1\r\nHost: loop-sniff.test\r\n\r\n";
    let got = tcp_echo_through(socks_port, "127.0.0.1", echo_port, request)
        .await
        .expect("loopback sniffing should route HTTP Host domain to free outbound");
    assert_eq!(got, request);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mkcp_finalmask_salamander_gecko_e2e() {
    let echo_port = spawn_tcp_echo().await;
    let kcp_port = free_udp_port().await;
    let finalmask = json!({
        "udp": [{
            "type": "salamander",
            "settings": {
                "password": "kcp-gecko-psk",
                "packetSize": "512-1200"
            }
        }]
    });
    let server_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "kcp-in", "listen": "127.0.0.1", "port": kcp_port,
            "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {
                "network": "mkcp",
                "security": "none",
                "kcpSettings": {"mtu": 1200, "tti": 20, "uplinkCapacity": 10, "downlinkCapacity": 20},
                "finalmask": finalmask
            }
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]
    });
    let _server = build_app(server_cfg).await;

    let socks_port = free_port();
    let client_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"address": "127.0.0.1", "port": kcp_port, "id": UUID, "encryption": "none"},
            "streamSettings": {
                "network": "mkcp",
                "security": "none",
                "kcpSettings": {"mtu": 1200, "tti": 20, "uplinkCapacity": 10, "downlinkCapacity": 20},
                "finalmask": finalmask
            }
        }]
    });
    let _client = build_app(client_cfg).await;

    let mut last_err = String::new();
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        match tcp_echo_through(socks_port, "127.0.0.1", echo_port, b"kcp-gecko").await {
            Ok(v) if v == b"kcp-gecko" => return,
            Ok(v) => last_err = format!("unexpected echo {v:?}"),
            Err(e) => last_err = e,
        }
    }
    panic!("mKCP salamander gecko echo failed: {last_err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn salamander_gecko_fragmentation_and_short_header() {
    use xray_rs::finalmask::{SalamanderConfig, UdpMask, UdpMaskState};
    let masks = [UdpMask::Salamander(SalamanderConfig {
        password: "gecko-unit-psk".to_string(),
        packet_size_min: 512,
        packet_size_max: 1200,
    })];
    let client = UdpMaskState::new(&masks).unwrap();
    let server = UdpMaskState::new(&masks).unwrap();
    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let fragmented_payload: Vec<u8> = std::iter::once(0x80)
        .chain((0..300u16).map(|i| (i % 251) as u8))
        .collect();
    client
        .send_outgoing(&sock_a, addr_b, false, &fragmented_payload)
        .await
        .unwrap();
    let mut buf = [0u8; 4096];
    let mut frames = 0usize;
    let mut reassembled = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while reassembled.is_none() {
        let (n, from) = tokio::time::timeout_at(deadline, sock_b.recv_from(&mut buf))
            .await
            .expect("gecko fragment receive timeout")
            .unwrap();
        frames += 1;
        assert!(
            (512..=1200).contains(&n),
            "gecko padded frame size {n} outside configured range"
        );
        if let Some(out) = server.decode_incoming(&buf[..n], from) {
            reassembled = Some(out);
        }
    }
    assert!(frames >= 2, "long-header payload should be fragmented");
    assert_eq!(reassembled.unwrap(), fragmented_payload);

    let short_payload = b"\x01short-header-payload".to_vec();
    client
        .send_outgoing(&sock_a, addr_b, false, &short_payload)
        .await
        .unwrap();
    let (n, from) = tokio::time::timeout(Duration::from_secs(2), sock_b.recv_from(&mut buf))
        .await
        .expect("gecko short receive timeout")
        .unwrap();
    assert_eq!(n, short_payload.len() + 8);
    let decoded = server.decode_incoming(&buf[..n], from).unwrap();
    assert_eq!(decoded, short_payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chrome_client_hello_fingerprint_tls12_and_tls13_e2e() {
    for (version, payload) in [("1.3", b"chrome-tls13".as_slice()), ("1.2", b"chrome-tls12".as_slice())] {
        let dir = temp_dir(&format!("chrome-{version}"));
        let domain = "chrome.test";
        let (cert_path, key_path, pin) = make_cert(&dir, domain);
        let echo_port = spawn_tcp_echo().await;
        let vless_port = free_port();

        let server_cfg = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "vless-in", "listen": "127.0.0.1", "port": vless_port,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{
                            "certificateFile": cert_path.to_string_lossy(),
                            "keyFile": key_path.to_string_lossy()
                        }],
                        "minVersion": version,
                        "maxVersion": version
                    }
                }
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]
        });
        let _server = build_app(server_cfg).await;

        let socks_port = free_port();
        let client_cfg = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
                "protocol": "socks", "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "tag": "proxy", "protocol": "vless",
                "settings": {"address": "127.0.0.1", "port": vless_port, "id": UUID, "encryption": "none"},
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": domain,
                        "pinnedPeerCertSha256": pin,
                        "disableSystemRoot": true,
                        "fingerprint": "chrome",
                        "minVersion": version,
                        "maxVersion": version
                    }
                }
            }]
        });
        let _client = build_app(client_cfg).await;

        let got = tcp_echo_through(socks_port, "127.0.0.1", echo_port, payload)
            .await
            .unwrap_or_else(|e| panic!("Chrome TLS {version} e2e failed: {e}"));
        assert_eq!(got, payload);
        let _ = fs::remove_dir_all(&dir);
    }
}
