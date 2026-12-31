use prost::Message;
use serde_json::json;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use xray_rs::app::App;
use xray_rs::config::XrayConfig;
use xray_rs::pb::xray::common::geodata::{Cidr, GeoIp, GeoIpList};

fn env_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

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
        "xray-rs-geodata-{name}-{}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_openssl(args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .output()
        .expect("run openssl");
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}{}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn make_ca_and_server_cert(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let ca_key = dir.join("ca.key");
    let ca_crt = dir.join("ca.crt");
    let server_key = dir.join("server.key");
    let server_csr = dir.join("server.csr");
    let server_crt = dir.join("server.crt");
    let ext = dir.join("server.ext");
    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_crt.to_str().unwrap(),
        "-days",
        "2",
        "-subj",
        "/CN=xray-rs-test-ca",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    run_openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        server_key.to_str().unwrap(),
        "-out",
        server_csr.to_str().unwrap(),
        "-subj",
        "/CN=localhost",
    ]);
    fs::write(
        &ext,
        "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
    )
    .unwrap();
    run_openssl(&[
        "x509",
        "-req",
        "-in",
        server_csr.to_str().unwrap(),
        "-CA",
        ca_crt.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        server_crt.to_str().unwrap(),
        "-days",
        "2",
        "-sha256",
        "-extfile",
        ext.to_str().unwrap(),
    ]);
    (ca_crt, server_crt, server_key)
}

async fn spawn_https_asset_server(
    cert_path: &Path,
    key_path: &Path,
    asset: Arc<Mutex<Vec<u8>>>,
) -> (u16, Arc<Mutex<Vec<String>>>) {
    let certs: Vec<_> = rustls_pemfile::certs(&mut &fs::read(cert_path).unwrap()[..])
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = rustls_pemfile::private_key(&mut &fs::read(key_path).unwrap()[..])
        .unwrap()
        .expect("server private key");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let requests2 = requests.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let asset = asset.clone();
            let requests = requests2.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    match tls.read(&mut tmp).await {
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
                let path = text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                requests.lock().unwrap().push(path.clone());
                if path == "/redirect.dat" {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: /geoip.dat\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                } else {
                    let body = asset.lock().unwrap().clone();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(head.as_bytes()).await;
                    let _ = tls.write_all(&body).await;
                }
                let _ = tls.shutdown().await;
            });
        }
    });
    (port, requests)
}

async fn spawn_tcp_echo() -> u16 {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = echo.accept().await else {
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
    echo_port
}

async fn spawn_h2_https_asset_server(
    cert_path: &Path,
    key_path: &Path,
    asset: Arc<Mutex<Vec<u8>>>,
) -> (u16, Arc<Mutex<Vec<String>>>) {
    let certs: Vec<_> = rustls_pemfile::certs(&mut &fs::read(cert_path).unwrap()[..])
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = rustls_pemfile::private_key(&mut &fs::read(key_path).unwrap()[..])
        .unwrap()
        .expect("server private key");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let requests2 = requests.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let asset = asset.clone();
            let requests = requests2.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(result) = conn.accept().await {
                    let Ok((req, mut respond)) = result else {
                        break;
                    };
                    let path = req.uri().path().to_string();
                    requests.lock().unwrap().push(path.clone());
                    if path == "/redirect.dat" {
                        let response = http::Response::builder()
                            .status(302)
                            .header("location", "/geoip.dat")
                            .body(())
                            .unwrap();
                        let _ = respond.send_response(response, true);
                    } else {
                        let body = asset.lock().unwrap().clone();
                        let response = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/octet-stream")
                            .header("content-length", body.len().to_string())
                            .body(())
                            .unwrap();
                        if let Ok(mut send) = respond.send_response(response, false) {
                            let _ = send.send_data(bytes::Bytes::from(body), true);
                        }
                    }
                }
            });
        }
    });
    (port, requests)
}

fn geoip_asset(ip: [u8; 4], prefix: u32) -> Vec<u8> {
    GeoIpList {
        entry: vec![GeoIp {
            code: "TEST".to_string(),
            cidr: vec![Cidr {
                ip: ip.to_vec(),
                prefix,
            }],
            reverse_match: false,
        }],
    }
    .encode_to_vec()
}

async fn tcp_echo_through(
    proxy_port: u16,
    target_ip: Ipv4Addr,
    target_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let mut s = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .map_err(|e| e.to_string())?;
    s.write_all(&[5, 1, 0]).await.map_err(|e| e.to_string())?;
    let mut auth = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut auth))
        .await
        .map_err(|_| "socks auth timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&target_ip.octets());
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).await.map_err(|e| e.to_string())?;
    let mut hdr = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut hdr))
        .await
        .map_err(|_| "socks connect timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if hdr[0] != 5 || hdr[1] != 0 {
        return Err(format!("socks connect failed {hdr:?}"));
    }
    let mut tail = [0u8; 6];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut tail))
        .await
        .map_err(|_| "socks connect tail timeout".to_string())?
        .map_err(|e| e.to_string())?;
    s.write_all(payload).await.map_err(|e| e.to_string())?;
    let mut out = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut out))
        .await
        .map_err(|_| "echo timeout".to_string())?
        .map_err(|e| e.to_string())?;
    Ok(out)
}

async fn build_app(cfg: serde_json::Value) -> Arc<App> {
    let parsed: XrayConfig = serde_json::from_value(cfg).expect("config parse");
    App::build(parsed, Vec::new(), Vec::new())
        .await
        .expect("app build")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn geodata_https_redirect_swap_reload_and_rollback() {
    let _guard = env_lock().lock().await;
    let dir = temp_dir("reload");
    let (ca_crt, server_crt, server_key) = make_ca_and_server_cert(&dir);
    let asset = Arc::new(Mutex::new(geoip_asset([198, 51, 100, 0], 24)));
    let (https_port, requests) =
        spawn_https_asset_server(&server_crt, &server_key, asset.clone()).await;

    let asset_dir = dir.join("assets");
    fs::create_dir_all(&asset_dir).unwrap();
    let geoip_path = asset_dir.join("geoip.dat");
    fs::write(&geoip_path, asset.lock().unwrap().clone()).unwrap();
    std::env::set_var("XRAY_LOCATION_ASSET", &asset_dir);
    std::env::set_var("SSL_CERT_FILE", &ca_crt);

    let echo_port = spawn_tcp_echo().await;

    let socks_port = free_port();
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}}
        ],
        "routing": {
            "rules": [
                {"type": "field", "ip": ["geoip:TEST"], "outboundTag": "block"}
            ]
        },
        "geodata": {
            "cron": "0 0 1 1 *",
            "outbound": "direct",
            "assets": [{
                "url": format!("https://127.0.0.1:{https_port}/redirect.dat"),
                "file": "geoip.dat"
            }]
        }
    });
    let app = build_app(cfg).await;

    // Initial TEST range does not include 127.0.0.1, so direct echo succeeds.
    let got = tcp_echo_through(socks_port, Ipv4Addr::LOCALHOST, echo_port, b"geo-before")
        .await
        .expect("initial geo routing should allow localhost");
    assert_eq!(got, b"geo-before");

    // Scheduler starts when cron is set.
    let sched = xray_rs::geodata::start(app.clone())
        .await
        .expect("geodata start")
        .expect("cron handle");
    sched.abort();

    // Download new asset via HTTPS through a redirect, swap and reload rules.
    let new_bytes = geoip_asset([127, 0, 0, 1], 32);
    *asset.lock().unwrap() = new_bytes.clone();
    xray_rs::geodata::reload_now(&app)
        .await
        .expect("geodata reload_now");
    assert_eq!(fs::read(&geoip_path).unwrap(), new_bytes);
    let reqs = requests.lock().unwrap().clone();
    assert!(
        reqs.iter().any(|p| p == "/redirect.dat") && reqs.iter().any(|p| p == "/geoip.dat"),
        "expected redirect then asset download: {reqs:?}"
    );
    assert!(
        tcp_echo_through(socks_port, Ipv4Addr::LOCALHOST, echo_port, b"geo-blocked")
            .await
            .is_err(),
        "reloaded geoip rule should block localhost"
    );

    // Invalid downloaded payload must fail before swapping, keeping old asset/rule.
    *asset.lock().unwrap() = vec![0xff, 0xff, 0xff, 0xff];
    assert!(
        xray_rs::geodata::reload_now(&app).await.is_err(),
        "invalid geodata payload must be rejected"
    );
    assert_eq!(fs::read(&geoip_path).unwrap(), new_bytes);
    assert!(
        tcp_echo_through(socks_port, Ipv4Addr::LOCALHOST, echo_port, b"geo-still-blocked")
            .await
            .is_err(),
        "failed reload must preserve previous geoip rule"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn geodata_https_http2_download() {
    let _guard = env_lock().lock().await;
    let dir = temp_dir("h2");
    let (ca_crt, server_crt, server_key) = make_ca_and_server_cert(&dir);
    let asset = Arc::new(Mutex::new(geoip_asset([198, 51, 100, 0], 24)));
    let (https_port, requests) =
        spawn_h2_https_asset_server(&server_crt, &server_key, asset.clone()).await;

    let asset_dir = dir.join("assets");
    fs::create_dir_all(&asset_dir).unwrap();
    let geoip_path = asset_dir.join("geoip.dat");
    fs::write(&geoip_path, asset.lock().unwrap().clone()).unwrap();
    std::env::set_var("XRAY_LOCATION_ASSET", &asset_dir);
    std::env::set_var("SSL_CERT_FILE", &ca_crt);

    let echo_port = spawn_tcp_echo().await;
    let socks_port = free_port();
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth"}
        }],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}}
        ],
        "routing": {
            "rules": [
                {"type": "field", "ip": ["geoip:TEST"], "outboundTag": "block"}
            ]
        },
        "geodata": {
            "cron": "0 0 1 1 *",
            "outbound": "direct",
            "assets": [{
                "url": format!("https://127.0.0.1:{https_port}/redirect.dat"),
                "file": "geoip.dat"
            }]
        }
    });
    let app = build_app(cfg).await;

    let got = tcp_echo_through(socks_port, Ipv4Addr::LOCALHOST, echo_port, b"h2-before")
        .await
        .expect("initial geo routing should allow localhost");
    assert_eq!(got, b"h2-before");

    let new_bytes = geoip_asset([127, 0, 0, 1], 32);
    *asset.lock().unwrap() = new_bytes.clone();
    xray_rs::geodata::reload_now(&app)
        .await
        .expect("geodata http2 reload");
    assert_eq!(fs::read(&geoip_path).unwrap(), new_bytes);
    let reqs = requests.lock().unwrap().clone();
    assert!(
        reqs.iter().any(|p| p == "/redirect.dat") && reqs.iter().any(|p| p == "/geoip.dat"),
        "expected http2 redirect then asset download: {reqs:?}"
    );
    assert!(
        tcp_echo_through(socks_port, Ipv4Addr::LOCALHOST, echo_port, b"h2-blocked")
            .await
            .is_err(),
        "reloaded geoip rule should block localhost"
    );
    let _ = fs::remove_dir_all(&dir);
}
