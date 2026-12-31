use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use xray_rs::app::App;
use xray_rs::config::XrayConfig;

const UUID: &str = "11111111-1111-1111-1111-111111111111";

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

async fn socks_http(port: u16, target: u16) -> Result<String, String> {
    let mut s = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    s.write_all(&[5, 1, 0]).await.map_err(|e| e.to_string())?;
    let mut auth = [0u8; 2];
    s.read_exact(&mut auth).await.map_err(|e| e.to_string())?;
    if auth != [5, 0] {
        return Err(format!("bad socks auth {auth:?}"));
    }
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&target.to_be_bytes());
    s.write_all(&req).await.map_err(|e| e.to_string())?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    if hdr[0] != 5 || hdr[1] != 0 {
        return Err(format!("bad socks connect {hdr:?}"));
    }
    match hdr[3] {
        1 => {
            let mut rest = [0u8; 6];
            s.read_exact(&mut rest).await.map_err(|e| e.to_string())?;
        }
        4 => {
            let mut rest = [0u8; 18];
            s.read_exact(&mut rest).await.map_err(|e| e.to_string())?;
        }
        _ => return Err("unsupported atyp".to_string()),
    }
    s.write_all(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let mut data = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match s.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&buf[..n]);
                if data.windows(10).any(|w| w == b"REVERSE-OK") {
                    break;
                }
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    let text = String::from_utf8_lossy(&data).to_string();
    if !text.starts_with("REVERSE-OK") {
        return Err(format!("bad target response {text:?}"));
    }
    Ok(text)
}

async fn socks_udp(port: u16, target: u16) -> Result<Vec<u8>, String> {
    let mut ctrl = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    ctrl.write_all(&[5, 1, 0]).await.map_err(|e| e.to_string())?;
    let mut auth = [0u8; 2];
    ctrl.read_exact(&mut auth).await.map_err(|e| e.to_string())?;
    if auth != [5, 0] {
        return Err(format!("bad socks auth {auth:?}"));
    }
    ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| e.to_string())?;
    let mut hdr = [0u8; 4];
    ctrl.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    if hdr[0] != 5 || hdr[1] != 0 {
        return Err(format!("bad socks udp associate {hdr:?}"));
    }
    let relay_ip = match hdr[3] {
        1 => {
            let mut ip = [0u8; 4];
            ctrl.read_exact(&mut ip).await.map_err(|e| e.to_string())?;
            std::net::Ipv4Addr::from(ip)
        }
        other => return Err(format!("unexpected relay atyp {other}")),
    };
    let mut port_b = [0u8; 2];
    ctrl.read_exact(&mut port_b)
        .await
        .map_err(|e| e.to_string())?;
    let relay_port = u16::from_be_bytes(port_b);
    let relay = if relay_ip.is_unspecified() {
        std::net::SocketAddr::from(([127, 0, 0, 1], relay_port))
    } else {
        std::net::SocketAddr::new(std::net::IpAddr::V4(relay_ip), relay_port)
    };
    let udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let mut pkt = vec![0u8, 0, 0, 1, 127, 0, 0, 1];
    pkt.extend_from_slice(&target.to_be_bytes());
    pkt.extend_from_slice(b"hello-udp");
    udp.send_to(&pkt, relay).await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 1024];
    let (n, _) = udp.recv_from(&mut buf).await.map_err(|e| e.to_string())?;
    let data = buf[..n].to_vec();
    if !data.ends_with(b"UDP-OK:hello-udp") {
        return Err(format!("bad udp response {data:?}"));
    }
    drop(ctrl);
    Ok(data)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vless_reverse_tcp_and_udp_roundtrip() {
    let vless_port = free_port();
    let portal_socks_port = free_port();
    let bridge_dummy_port = free_port();

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_tcp = tcp_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = tcp_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let resp = format!("REVERSE-OK:{n}\n");
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let udp_target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_udp = udp_target.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, from)) = udp_target.recv_from(&mut buf).await else {
                break;
            };
            let mut resp = b"UDP-OK:".to_vec();
            resp.extend_from_slice(&buf[..n]);
            let _ = udp_target.send_to(&resp, from).await;
        }
    });

    let portal_json = format!(
        r#"{{
          "log": {{"loglevel": "warning"}},
          "inbounds": [
            {{
              "tag": "vless-in",
              "listen": "127.0.0.1",
              "port": {vless_port},
              "protocol": "vless",
              "settings": {{
                "clients": [{{"id": "{UUID}", "email": "bridge@test", "reverse": {{"tag": "portal-out"}}}}],
                "decryption": "none"
              }}
            }},
            {{
              "tag": "external-in",
              "listen": "127.0.0.1",
              "port": {portal_socks_port},
              "protocol": "socks",
              "settings": {{"auth": "noauth", "udp": true}}
            }}
          ],
          "outbounds": [
            {{"tag": "direct", "protocol": "freedom", "settings": {{"finalRules": [{{"action": "allow"}}]}}}}
          ],
          "routing": {{
            "rules": [
              {{"type": "field", "inboundTag": ["external-in"], "outboundTag": "portal-out"}}
            ]
          }}
        }}"#
    );
    let bridge_json = format!(
        r#"{{
          "log": {{"loglevel": "warning"}},
          "inbounds": [
            {{
              "tag": "dummy-in",
              "listen": "127.0.0.1",
              "port": {bridge_dummy_port},
              "protocol": "socks",
              "settings": {{"auth": "noauth", "udp": true}}
            }}
          ],
          "outbounds": [
            {{"tag": "freedom", "protocol": "freedom", "settings": {{"finalRules": [{{"action": "allow"}}]}}}},
            {{
              "tag": "to-portal",
              "protocol": "vless",
              "settings": {{
                "address": "127.0.0.1",
                "port": {vless_port},
                "id": "{UUID}",
                "email": "bridge@test",
                "encryption": "none",
                "reverse": {{"tag": "bridge-in"}}
              }}
            }}
          ],
          "routing": {{
            "rules": [
              {{"type": "field", "inboundTag": ["bridge-in"], "outboundTag": "freedom"}}
            ]
          }}
        }}"#
    );

    let portal_cfg: XrayConfig = serde_json::from_str(&portal_json).unwrap();
    let bridge_cfg: XrayConfig = serde_json::from_str(&bridge_json).unwrap();
    let _portal = App::build(portal_cfg, Vec::new(), Vec::new()).await.unwrap();
    let _bridge = App::build(bridge_cfg, Vec::new(), Vec::new()).await.unwrap();

    let mut last_err = String::new();
    let mut tcp_ok = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        match tokio::time::timeout(Duration::from_secs(2), socks_http(portal_socks_port, target_tcp)).await {
            Ok(Ok(_)) => {
                tcp_ok = true;
                break;
            }
            Ok(Err(e)) => last_err = e,
            Err(_) => last_err = "timeout".to_string(),
        }
    }
    assert!(tcp_ok, "reverse tcp failed: {last_err}");

    let udp_res = tokio::time::timeout(Duration::from_secs(5), socks_udp(portal_socks_port, target_udp))
        .await
        .unwrap_or_else(|_| Err("timeout".to_string()));
    assert!(udp_res.is_ok(), "reverse udp failed: {:?}", udp_res.err());
}
