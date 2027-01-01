use crate::app::App;
use crate::crypto::{ss_password_to_key, SsCipherKind};
use crate::net::{Address, Destination};
use crate::proto::ss2022::{self, Ss2022Method};
use crate::proto::stream::{ss_derive_cipher, SsStream};
use crate::proxy::BoxedStream;
use crate::users::UserManager;
use rand::RngCore;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone)]
pub struct ShadowsocksInbound {
    pub users: Arc<UserManager>,
    pub udp_enabled: bool,
    pub server_psk: Option<String>,
    pub relay: Option<Arc<Ss2022RelayServer>>,
}

pub struct Ss2022RelayDestination {
    pub key: Vec<u8>,
    pub email: String,
    pub level: u32,
    pub server: Destination,
}

pub struct Ss2022RelayServer {
    pub method: Ss2022Method,
    pub psk: Vec<u8>,
    pub destinations: Vec<Ss2022RelayDestination>,
    pub by_hash: HashMap<[u8; 16], usize>,
}

impl Ss2022RelayServer {
    pub fn new(
        method: Ss2022Method,
        server_key: &str,
        dests: Vec<(String, Destination, String, u32)>,
    ) -> Result<Self, String> {
        if method == Ss2022Method::ChaCha20Poly1305 {
            return Err("shadowsocks 2022 relay only supports aes methods".to_string());
        }
        let klen = method.key_len();
        let psk = ss2022::decode_psk(server_key, klen)?;
        let mut destinations = Vec::new();
        let mut by_hash = HashMap::new();
        for (idx, (key_b64, server, email, level)) in dests.into_iter().enumerate() {
            if key_b64.is_empty() {
                return Err("shadowsocks 2022 relay destination key is empty".to_string());
            }
            let key = ss2022::decode_psk(&key_b64, klen)?;
            let hash = ss2022::user_key_hash16(&key)?;
            by_hash.insert(hash, idx);
            destinations.push(Ss2022RelayDestination {
                key,
                email,
                level,
                server,
            });
        }
        Ok(Self {
            method,
            psk,
            destinations,
            by_hash,
        })
    }

    fn transform_udp(&self, packet: &[u8]) -> Option<(usize, Vec<u8>, u64)> {
        if packet.len() < 32 {
            return None;
        }
        let mut header = [0u8; 16];
        header.copy_from_slice(&packet[..16]);
        ss2022::aes_ecb_block(&self.psk, &mut header, false).ok()?;
        let sid = u64::from_be_bytes(header[..8].try_into().ok()?);
        let mut id_block = [0u8; 16];
        id_block.copy_from_slice(&packet[16..32]);
        ss2022::aes_ecb_block(&self.psk, &mut id_block, false).ok()?;
        for i in 0..16 {
            id_block[i] ^= header[i];
        }
        let idx = *self.by_hash.get(&id_block)?;
        let mut new_header = header;
        ss2022::aes_ecb_block(&self.destinations[idx].key, &mut new_header, true).ok()?;
        let mut out = Vec::with_capacity(packet.len() - 16);
        out.extend_from_slice(&new_header);
        out.extend_from_slice(&packet[32..]);
        Some((idx, out, sid))
    }
}

#[derive(Clone, Debug)]
pub struct ShadowsocksClientConfig {
    pub server: Destination,
    pub method: String,
    pub password: String,
    pub email: String,
    pub level: u32,
}

pub fn random_salt(len: usize) -> Vec<u8> {
    let mut salt = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut salt);
    salt
}

pub fn parse_user_cipher(user: &crate::users::UserEntry) -> Result<(SsCipherKind, Vec<u8>), String> {
    let kind = SsCipherKind::from_str(&user.cipher)
        .ok_or_else(|| format!("unsupported shadowsocks cipher '{}'", user.cipher))?;
    let key = ss_password_to_key(&user.id, kind.key_len());
    Ok((kind, key))
}

pub async fn read_ss_addr(stream: &mut BoxedStream) -> Result<(Address, u16), String> {
    let mut atyp = [0u8; 1];
    stream
        .read_exact(&mut atyp)
        .await
        .map_err(|e| format!("failed to read shadowsocks address type: {e}"))?;
    let addr = match atyp[0] & 0x0f {
        1 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            Address::Ip(IpAddr::V4(Ipv4Addr::from(b)))
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(|e| e.to_string())?;
            let mut b = vec![0u8; len[0] as usize];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            Address::Domain(String::from_utf8_lossy(&b).to_string())
        }
        4 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            Address::Ip(IpAddr::V6(Ipv6Addr::from(b)))
        }
        other => return Err(format!("invalid shadowsocks address type {other}")),
    };
    let mut port_b = [0u8; 2];
    stream
        .read_exact(&mut port_b)
        .await
        .map_err(|e| e.to_string())?;
    Ok((addr, u16::from_be_bytes(port_b)))
}

pub fn read_ss_addr_from_slice(data: &[u8], pos: &mut usize) -> Result<(Address, u16), String> {
    if *pos >= data.len() {
        return Err("truncated shadowsocks address".to_string());
    }
    let atyp = data[*pos] & 0x0f;
    *pos += 1;
    let addr = match atyp {
        1 => {
            if *pos + 4 > data.len() {
                return Err("truncated shadowsocks ipv4 address".to_string());
            }
            let ip = Ipv4Addr::from([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]);
            *pos += 4;
            Address::Ip(IpAddr::V4(ip))
        }
        3 => {
            if *pos >= data.len() {
                return Err("truncated shadowsocks domain length".to_string());
            }
            let len = data[*pos] as usize;
            *pos += 1;
            if *pos + len > data.len() {
                return Err("truncated shadowsocks domain".to_string());
            }
            let d = String::from_utf8_lossy(&data[*pos..*pos + len]).to_string();
            *pos += len;
            Address::Domain(d)
        }
        4 => {
            if *pos + 16 > data.len() {
                return Err("truncated shadowsocks ipv6 address".to_string());
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&data[*pos..*pos + 16]);
            *pos += 16;
            Address::Ip(IpAddr::V6(Ipv6Addr::from(b)))
        }
        other => return Err(format!("invalid shadowsocks address type {other}")),
    };
    if *pos + 2 > data.len() {
        return Err("truncated shadowsocks port".to_string());
    }
    let port = u16::from_be_bytes([data[*pos], data[*pos + 1]]);
    *pos += 2;
    Ok((addr, port))
}

pub fn write_ss_addr(out: &mut Vec<u8>, addr: &Address, port: u16) {
    match addr {
        Address::Ip(IpAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        Address::Ip(IpAddr::V6(v6)) => {
            out.push(4);
            out.extend_from_slice(&v6.octets());
        }
        Address::Domain(d) => {
            let b = d.as_bytes();
            let len = b.len().min(255);
            out.push(3);
            out.push(len as u8);
            out.extend_from_slice(&b[..len]);
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
}

pub async fn handle_inbound(
    app: Arc<App>,
    tag: &str,
    cfg: &ShadowsocksInbound,
    mut stream: BoxedStream,
    peer: SocketAddr,
    local: SocketAddr,
) -> Result<(), String> {
    if let Some(relay) = &cfg.relay {
        let klen = relay.method.key_len();
        let mut head = vec![0u8; klen + 16];
        stream
            .read_exact(&mut head)
            .await
            .map_err(|e| format!("failed to read shadowsocks relay header: {e}"))?;
        let salt = head[..klen].to_vec();
        let mut id_block = [0u8; 16];
        id_block.copy_from_slice(&head[klen..klen + 16]);
        let subkey = ss2022::identity_subkey(&relay.psk, &salt, klen)?;
        ss2022::aes_ecb_block(&subkey, &mut id_block, false)?;
        let Some(&idx) = relay.by_hash.get(&id_block) else {
            return Err("invalid shadowsocks 2022 relay request".to_string());
        };
        let dest = &relay.destinations[idx];
        let wrapped: BoxedStream = Box::new(crate::fallback::PrefixStream::new(salt, stream));
        app.handle_tcp(
            tag,
            "shadowsocks",
            if dest.email.is_empty() {
                None
            } else {
                Some(dest.email.clone())
            },
            peer,
            local,
            0,
            dest.server.clone(),
            wrapped,
            Vec::new(),
        )
        .await;
        return Ok(());
    }
    let hs_timeout = app.policy.user_policy(0).handshake.max(std::time::Duration::from_secs(5));
    let entries = cfg.users.all();
    let ss2022_entries: Vec<_> = entries
        .iter()
        .filter(|u| Ss2022Method::from_str(&u.cipher).is_some())
        .cloned()
        .collect();
    let mut server_psk: Option<Vec<u8>> = None;
    let mut max_need = 50usize;
    if !ss2022_entries.is_empty() {
        server_psk = if let Some(pw) = &cfg.server_psk {
            let method = Ss2022Method::from_str(&ss2022_entries[0].cipher).unwrap();
            Some(ss2022::decode_psk(pw, method.key_len())?)
        } else {
            None
        };
        max_need = ss2022_entries
            .iter()
            .filter_map(|u| Ss2022Method::from_str(&u.cipher))
            .map(|m| {
                if server_psk.is_some() {
                    m.key_len() + 16 + 27
                } else {
                    m.key_len() + 27
                }
            })
            .max()
            .unwrap_or(50)
            .max(50);
    }

    let deadline = tokio::time::Instant::now() + hs_timeout;
    let mut first_buf = vec![0u8; max_need];
    let mut have = 0usize;
    while have < max_need {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, stream.read(&mut first_buf[have..max_need])).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => have += n,
            Ok(Err(e)) => return Err(format!("failed to read shadowsocks first packet: {e}")),
            Err(_) => break,
        }
    }
    if have == 0 {
        return Err("shadowsocks connection closed before header".to_string());
    }
    let mut bs_all = first_buf[..have].to_vec();

    if !ss2022_entries.is_empty() {
        for user in &ss2022_entries {
            if let Some(auth) = ss2022::try_match_server(user, &bs_all, server_psk.as_deref())? {
                let consumed = auth.consumed;
                let leftover = bs_all[consumed..].to_vec();
                let (boxed, target) =
                    ss2022::complete_server(stream, auth, leftover).await?;
                app.handle_tcp(
                    tag,
                    "shadowsocks",
                    Some(user.email.clone()),
                    peer,
                    local,
                    0,
                    target,
                    boxed,
                    Vec::new(),
                )
                .await;
                return Ok(());
            }
        }
    }

    if bs_all.len() < 50 {
        let mut extra = vec![0u8; 50 - bs_all.len()];
        match tokio::time::timeout(hs_timeout, stream.read_exact(&mut extra)).await {
            Ok(Ok(_)) => bs_all.extend_from_slice(&extra),
            Ok(Err(e)) => return Err(format!("failed to read shadowsocks first packet: {e}")),
            Err(_) => return Err("shadowsocks first packet read timeout".to_string()),
        }
    }

    let mut matched = None;
    for u in &entries {
        let Ok((kind, key)) = parse_user_cipher(u) else {
            continue;
        };
        let klen = kind.key_len();
        if bs_all.len() < klen + 18 {
            continue;
        }
        let salt = &bs_all[..klen];
        let Ok(cipher) = ss_derive_cipher(kind, &key, salt) else {
            continue;
        };
        let zeros = [0u8; 24];
        if cipher
            .open(&zeros[..kind.nonce_len()], &bs_all[klen..klen + 18])
            .is_ok()
        {
            matched = Some((u.clone(), kind, key, klen));
            break;
        }
    }
    if let Some((user, kind, key, klen)) = matched {
        let recv_salt = bs_all[..klen].to_vec();
        let prebuffer = bs_all[klen..].to_vec();
        let send_salt = random_salt(klen);
        stream
            .write_all(&send_salt)
            .await
            .map_err(|e| format!("failed to write shadowsocks salt: {e}"))?;
        let ss = SsStream::new_server(stream, kind, &key, &recv_salt, &send_salt, prebuffer)?;
        let mut boxed: BoxedStream = Box::new(ss);
        let (addr, port) = match tokio::time::timeout(hs_timeout, read_ss_addr(&mut boxed)).await {
            Ok(r) => r?,
            Err(_) => return Err("shadowsocks address read timeout".to_string()),
        };
        let target = Destination::new(addr, port);
        app.handle_tcp(
            tag,
            "shadowsocks",
            Some(user.email),
            peer,
            local,
            0,
            target,
            boxed,
            Vec::new(),
        )
        .await;
        return Ok(());
    }
    Err("failed to match a shadowsocks user".to_string())
}

pub async fn dial(
    mut stream: BoxedStream,
    cfg: &ShadowsocksClientConfig,
    target: &Destination,
) -> Result<BoxedStream, String> {
    if let Some(method) = Ss2022Method::from_str(&cfg.method) {
        return ss2022::client_connect(stream, method, &cfg.password, target).await;
    }
    let kind = SsCipherKind::from_str(&cfg.method)
        .ok_or_else(|| format!("unsupported shadowsocks cipher '{}'", cfg.method))?;
    let key = ss_password_to_key(&cfg.password, kind.key_len());
    let send_salt = random_salt(kind.key_len());
    stream
        .write_all(&send_salt)
        .await
        .map_err(|e| format!("failed to write shadowsocks salt: {e}"))?;
    let ss = SsStream::new_client(stream, kind, &key, send_salt, kind.key_len())?;
    let mut boxed: BoxedStream = Box::new(ss);
    let mut header = Vec::new();
    write_ss_addr(&mut header, &target.address, target.port);
    boxed
        .write_all(&header)
        .await
        .map_err(|e| format!("failed to write shadowsocks address header: {e}"))?;
    Ok(boxed)
}


enum SsUdpCrypto {
    Legacy { kind: SsCipherKind, key: Vec<u8> },
    S2022 { server: Arc<ss2022::Ss2022UdpServer> },
}

struct SsUdpUser {
    email: String,
    crypto: SsUdpCrypto,
}

struct SsUdpSessionEntry {
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    peer: Arc<Mutex<SocketAddr>>,
}

struct SsUdpInboundState {
    users: Vec<Arc<SsUdpUser>>,
    socket: Arc<tokio::net::UdpSocket>,
    sessions: Mutex<HashMap<SsUdpSessionKey, SsUdpSessionEntry>>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct SsUdpSessionKey {
    peer: SocketAddr,
    target: String,
    port: u16,
    user_idx: usize,
    session_id: u64,
}

struct SsUdpPacketReader {
    rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
}

impl crate::app::PacketReader for SsUdpPacketReader {
    fn read_packet<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Option<Vec<u8>>>> + Send + 'a>> {
        Box::pin(async move {
            match self.rx.recv().await {
                Some(d) => Ok(Some(d)),
                None => Ok(None),
            }
        })
    }
}

struct SsUdpPacketWriter {
    state: Arc<SsUdpInboundState>,
    peer: Arc<Mutex<SocketAddr>>,
    target: Destination,
    user: Arc<SsUdpUser>,
    client_session_id: u64,
}

impl crate::app::PacketWriter for SsUdpPacketWriter {
    fn write_packet<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let frame = encrypt_udp_response(
                &self.user.crypto,
                self.client_session_id,
                &self.target,
                data,
            )
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
            let peer = *self.peer.lock().unwrap();
            self.state
                .socket
                .send_to(&frame, peer)
                .await
                .map(|_| ())
        })
    }
}

fn encrypt_udp_response(
    crypto: &SsUdpCrypto,
    client_session_id: u64,
    target: &Destination,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    match crypto {
        SsUdpCrypto::Legacy { kind, key } => {
            let salt = random_salt(kind.key_len());
            let cipher = ss_derive_cipher(*kind, key, &salt)?;
            let mut plain = Vec::with_capacity(32 + payload.len());
            write_ss_addr(&mut plain, &target.address, target.port);
            plain.extend_from_slice(payload);
            let zeros = [0u8; 24];
            let ct = cipher.seal(&zeros[..kind.nonce_len()], &plain)?;
            let mut out = Vec::with_capacity(salt.len() + ct.len());
            out.extend_from_slice(&salt);
            out.extend_from_slice(&ct);
            Ok(out)
        }
        SsUdpCrypto::S2022 { server } => {
            server.encrypt_response(client_session_id, target, payload)
        }
    }
}

fn decrypt_udp_request(
    users: &[Arc<SsUdpUser>],
    packet: &[u8],
) -> Option<(usize, Destination, Vec<u8>, u64)> {
    for user in users.iter() {
        if let SsUdpCrypto::S2022 { server } = &user.crypto {
            if server.is_multi() {
                if let Ok(dec) = server.decrypt(packet) {
                    if dec.user_index < users.len() {
                        return Some((
                            dec.user_index,
                            dec.target,
                            dec.payload,
                            dec.session_id,
                        ));
                    }
                }
                return None;
            }
            break;
        }
    }
    for (idx, user) in users.iter().enumerate() {
        match &user.crypto {
            SsUdpCrypto::Legacy { kind, key } => {
                let klen = kind.key_len();
                if packet.len() < klen + 16 {
                    continue;
                }
                let salt = &packet[..klen];
                let Ok(cipher) = ss_derive_cipher(*kind, key, salt) else {
                    continue;
                };
                let zeros = [0u8; 24];
                let Ok(pt) = cipher.open(&zeros[..kind.nonce_len()], &packet[klen..]) else {
                    continue;
                };
                let mut pos = 0usize;
                let Ok((addr, port)) = read_ss_addr_from_slice(&pt, &mut pos) else {
                    continue;
                };
                return Some((idx, Destination::new(addr, port), pt[pos..].to_vec(), 0));
            }
            SsUdpCrypto::S2022 { server } => {
                if let Ok(dec) = server.decrypt(packet) {
                    if server.is_multi() && dec.user_index != idx {
                        continue;
                    }
                    return Some((idx, dec.target, dec.payload, dec.session_id));
                }
            }
        }
    }
    None
}

pub async fn serve_udp(
    app: Arc<App>,
    tag: &str,
    cfg: ShadowsocksInbound,
    socket: Arc<tokio::net::UdpSocket>,
) -> Result<(), String> {
    if let Some(relay) = cfg.relay.clone() {
        return serve_relay_udp(app, tag, relay, socket).await;
    }
    let entries = cfg.users.all();
    let mut users = Vec::new();
    let ss2022_entries: Vec<_> = entries
        .iter()
        .filter(|u| Ss2022Method::from_str(&u.cipher).is_some())
        .cloned()
        .collect();
    if let Some(server_pw) = &cfg.server_psk {
        if !ss2022_entries.is_empty() {
            let method = Ss2022Method::from_str(&ss2022_entries[0].cipher).unwrap();
            let user_passwords: Vec<String> =
                ss2022_entries.iter().map(|u| u.password.clone()).collect();
            let server = Arc::new(ss2022::Ss2022UdpServer::new_multi(
                method,
                server_pw,
                &user_passwords,
            )?);
            for u in &ss2022_entries {
                users.push(Arc::new(SsUdpUser {
                    email: u.email.clone(),
                    crypto: SsUdpCrypto::S2022 {
                        server: server.clone(),
                    },
                }));
            }
        }
    } else {
        for u in entries {
            let crypto = if let Some(method) = Ss2022Method::from_str(&u.cipher) {
                let server = Arc::new(ss2022::Ss2022UdpServer::new(method, &u.password)?);
                SsUdpCrypto::S2022 { server }
            } else if let Ok((kind, key)) = parse_user_cipher(&u) {
                SsUdpCrypto::Legacy { kind, key }
            } else {
                continue;
            };
            users.push(Arc::new(SsUdpUser {
                email: u.email,
                crypto,
            }));
        }
    }
    if users.is_empty() {
        return Err("shadowsocks udp inbound has no usable users".to_string());
    }
    let state = Arc::new(SsUdpInboundState {
        users,
        socket: socket.clone(),
        sessions: Mutex::new(HashMap::new()),
    });
    let local_addr = socket
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, peer) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                return Err(format!("shadowsocks udp recv failed: {e}"));
            }
        };
        if n == 0 {
            continue;
        }
        let Some((user_idx, target, payload, session_id)) =
            decrypt_udp_request(&state.users, &buf[..n])
        else {
            continue;
        };
        // SS2022 logical sessions keep the same session ID when the client's
        // UDP source address changes (e.g. NAT rebinding); legacy SS has no
        // session ID, so those sessions remain keyed by peer.
        let key = SsUdpSessionKey {
            peer: if session_id == 0 {
                peer
            } else {
                SocketAddr::from(([0, 0, 0, 0], 0))
            },
            target: target.address.to_string(),
            port: target.port,
            user_idx,
            session_id,
        };
        let shared_peer = Arc::new(Mutex::new(peer));
        let user = state.users[user_idx].clone();
        let state2 = state.clone();
        let app2 = app.clone();
        let key2 = key.clone();
        {
            let mut sessions = state.sessions.lock().unwrap();
            if let Some(entry) = sessions.get(&key) {
                *entry.peer.lock().unwrap() = peer;
                if entry.tx.send(payload.clone()).is_ok() {
                    continue;
                }
            }
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
            let _ = tx.send(payload);
            sessions.insert(
                key.clone(),
                SsUdpSessionEntry {
                    tx: tx.clone(),
                    peer: shared_peer.clone(),
                },
            );
            let reader: Box<dyn crate::app::PacketReader> = Box::new(SsUdpPacketReader { rx });
            let writer = SsUdpPacketWriter {
                state: state2.clone(),
                peer: shared_peer.clone(),
                target: target.clone(),
                user: user.clone(),
                client_session_id: session_id,
            };
            let tag2 = tag.to_string();
            let keep_tx = tx.clone();
            tokio::spawn(async move {
                let mut reader = reader;
                let mut writer = writer;
                if let Err(e) = app2
                    .handle_udp_packets(
                        &tag2,
                        "shadowsocks",
                        if user.email.is_empty() {
                            None
                        } else {
                            Some(user.email.clone())
                        },
                        peer,
                        local_addr,
                        0,
                        target,
                        &mut *reader,
                        &mut writer,
                    )
                    .await
                {
                    crate::log_debug!("shadowsocks udp session ended: {}", e);
                }
                let mut sessions = state2.sessions.lock().unwrap();
                if sessions
                    .get(&key2)
                    .is_some_and(|entry| entry.tx.same_channel(&keep_tx))
                {
                    sessions.remove(&key2);
                }
            });
        }
    }
}


async fn serve_relay_udp(
    _app: Arc<App>,
    _tag: &str,
    relay: Arc<Ss2022RelayServer>,
    socket: Arc<tokio::net::UdpSocket>,
) -> Result<(), String> {
    type Key = (SocketAddr, usize, u64);
    type Sessions = HashMap<Key, tokio::sync::mpsc::UnboundedSender<Vec<u8>>>;
    let sessions: Arc<Mutex<Sessions>> = Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, peer) = socket
            .recv_from(&mut buf)
            .await
            .map_err(|e| format!("shadowsocks relay udp recv failed: {e}"))?;
        if n == 0 {
            continue;
        }
        let Some((idx, transformed, sid)) = relay.transform_udp(&buf[..n]) else {
            continue;
        };
        let key: Key = (peer, idx, sid);
        {
            let mut map = sessions.lock().unwrap();
            if let Some(tx) = map.get(&key) {
                if tx.send(transformed.clone()).is_ok() {
                    continue;
                }
            }
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
            let _ = tx.send(transformed);
            map.insert(key, tx);
            let dest_server = relay.destinations[idx].server.clone();
            let client_sock = socket.clone();
            let sessions2 = sessions.clone();
            tokio::spawn(async move {
                let remote = match crate::outbound::resolve_udp_target(&dest_server, "").await {
                    Ok(r) => r,
                    Err(_) => {
                        sessions2.lock().unwrap().remove(&key);
                        return;
                    }
                };
                let bind = if remote.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                let up = match tokio::net::UdpSocket::bind(bind).await {
                    Ok(s) => s,
                    Err(_) => {
                        sessions2.lock().unwrap().remove(&key);
                        return;
                    }
                };
                if up.connect(remote).await.is_err() {
                    sessions2.lock().unwrap().remove(&key);
                    return;
                }
                let mut rx = rx;
                let mut rbuf = vec![0u8; 65535];
                loop {
                    tokio::select! {
                        msg = rx.recv() => {
                            match msg {
                                Some(data) => {
                                    if up.send(&data).await.is_err() {
                                        break;
                                    }
                                }
                                None => break,
                            }
                        }
                        res = up.recv(&mut rbuf) => {
                            match res {
                                Ok(n) if n > 0 => {
                                    let _ = client_sock.send_to(&rbuf[..n], peer).await;
                                }
                                Ok(_) => {}
                                Err(_) => break,
                            }
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_secs(120)) => break,
                    }
                }
                sessions2.lock().unwrap().remove(&key);
            });
        }
    }
}
