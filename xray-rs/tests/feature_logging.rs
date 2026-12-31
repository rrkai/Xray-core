use serde_json::json;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const XRAY: &str = env!("CARGO_BIN_EXE_xray");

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
        "xray-rs-logging-{name}-{}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

async fn spawn_tcp_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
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

fn encode_dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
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

async fn spawn_mock_dns(ip: Ipv4Addr) -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (n, from) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            let query = &buf[..n];
            let Some(qend) = dns_question_end(query) else {
                continue;
            };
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
                resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
                resp.extend_from_slice(&ip.octets());
            }
            let _ = sock.send_to(&resp, from).await;
        }
    });
    port
}

async fn spawn_xray(dir: &Path, cfg: serde_json::Value, wait_port: u16) -> Child {
    let cfg_path = dir.join("config.json");
    fs::write(&cfg_path, cfg.to_string()).unwrap();
    let mut child = Command::new(XRAY)
        .arg("run")
        .arg("-c")
        .arg(&cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn xray binary");
    let addr: SocketAddr = format!("127.0.0.1:{wait_port}").parse().unwrap();
    let mut ready = false;
    for _ in 0..80 {
        if let Ok(Some(status)) = child.try_wait() {
            panic!("xray child exited early with {status}");
        }
        if tokio::time::timeout(Duration::from_millis(150), TcpStream::connect(addr))
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false)
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !ready {
        let _ = child.kill();
        panic!("xray child did not open port {wait_port}");
    }
    child
}

async fn http_connect_echo(proxy_port: u16, host: &str, echo_port: u16) {
    let mut s = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("connect http inbound");
    let req = format!(
        "CONNECT {host}:{echo_port} HTTP/1.1\r\nHost: {host}:{echo_port}\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    loop {
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut b))
            .await
            .expect("connect response timeout")
            .unwrap();
        head.push(b[0]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head);
    assert!(text.starts_with("HTTP/1.1 200"), "connect failed: {text}");
    s.write_all(b"PING").await.unwrap();
    let mut echo = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut echo))
        .await
        .expect("echo timeout")
        .unwrap();
    assert_eq!(&echo, b"PING");
    drop(s);
}

fn base_config(http_port: u16, dns_port: u16, log: serde_json::Value) -> serde_json::Value {
    json!({
        "log": log,
        "inbounds": [{
            "tag": "http-in", "listen": "127.0.0.1", "port": http_port,
            "protocol": "http", "settings": {}
        }],
        "outbounds": [{
            "tag": "direct", "protocol": "freedom",
            "settings": {"domainStrategy": "UseIP"}
        }],
        "dns": {
            "servers": [{"address": "127.0.0.1", "port": dns_port}],
            "queryStrategy": "UseIPv4"
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn logging_error_file_access_mask_and_dns_log() {
    let echo_port = spawn_tcp_echo().await;
    let dns_port = spawn_mock_dns(Ipv4Addr::new(127, 0, 0, 1)).await;
    let dir = temp_dir("files");
    let http_port = free_port();
    let access_path = dir.join("access.log");
    let error_path = dir.join("error.log");
    let cfg = base_config(
        http_port,
        dns_port,
        json!({
            "access": access_path.to_string_lossy(),
            "error": error_path.to_string_lossy(),
            "loglevel": "info",
            "dnsLog": true,
            "maskAddress": "half"
        }),
    );
    let mut child = spawn_xray(&dir, cfg, http_port).await;
    http_connect_echo(http_port, "test.log.example", echo_port).await;
    http_connect_echo(http_port, "test.log.example", echo_port).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = child.kill();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        error_path.exists(),
        "error log file was not created; stdout={stdout} stderr={stderr}"
    );
    let error_text = fs::read_to_string(&error_path).unwrap();
    assert!(
        error_text.contains("started."),
        "error log missing startup info: {error_text}"
    );
    assert!(
        !error_text.contains("accepted tcp:"),
        "access line leaked into error log: {error_text}"
    );

    let access_text = fs::read_to_string(&access_path).expect("access log file");
    assert!(
        access_text.contains("from 127.0.*.*:"),
        "access mask address not applied: {access_text}"
    );
    assert!(
        access_text.contains("accepted tcp:test.log.example:"),
        "access line missing: {access_text}"
    );
    assert!(
        access_text.contains("got answer: test.log.example -> [127.0.*.*]"),
        "dns log missing: {access_text}"
    );
    assert!(
        access_text.contains("cache HIT: test.log.example -> [127.0.*.*]"),
        "dns cache hit log missing: {access_text}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn logging_none_disables_access_and_error() {
    let echo_port = spawn_tcp_echo().await;
    let dns_port = spawn_mock_dns(Ipv4Addr::new(127, 0, 0, 1)).await;
    let dir = temp_dir("none");
    let http_port = free_port();
    let access_path = dir.join("access.log");
    let error_path = dir.join("error.log");
    let cfg = base_config(
        http_port,
        dns_port,
        json!({
            "access": access_path.to_string_lossy(),
            "error": error_path.to_string_lossy(),
            "loglevel": "none",
            "dnsLog": true,
            "maskAddress": "full"
        }),
    );
    let mut child = spawn_xray(&dir, cfg, http_port).await;
    http_connect_echo(http_port, "test.none.example", echo_port).await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let _ = child.kill();
    let out = child.wait_with_output().unwrap();
    assert!(
        !access_path.exists(),
        "loglevel none must not create access log"
    );
    assert!(
        !error_path.exists(),
        "loglevel none must not create error log"
    );
    assert!(out.stdout.is_empty(), "stdout should stay empty: {:?}", String::from_utf8_lossy(&out.stdout));
    assert!(out.stderr.is_empty(), "stderr should stay empty: {:?}", String::from_utf8_lossy(&out.stderr));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn logging_present_section_defaults_access_to_console() {
    let echo_port = spawn_tcp_echo().await;
    let dns_port = spawn_mock_dns(Ipv4Addr::new(127, 0, 0, 1)).await;
    let dir = temp_dir("console");
    let http_port = free_port();
    // No access/error paths: Go defaults both loggers to console when log section exists.
    let cfg = base_config(
        http_port,
        dns_port,
        json!({"loglevel": "info", "dnsLog": true}),
    );
    let mut child = spawn_xray(&dir, cfg, http_port).await;
    http_connect_echo(http_port, "test.console.example", echo_port).await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let _ = child.kill();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        stdout.contains("started."),
        "console error logger missing startup log: {stdout}"
    );
    assert!(
        stdout.contains("accepted tcp:test.console.example:"),
        "console access logger missing access line: {stdout}"
    );
    assert!(
        stdout.contains("got answer: test.console.example -> [127.0.0.1]"),
        "console DNS log missing: {stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}
