use crate::app::App;
use crate::net::{Address, Destination};
use crate::proxy::BoxedStream;
use crate::users::UserManager;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::future::Future;
use std::io;
use std::pin::Pin;
use tokio::io::{
    AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf,
};

#[derive(Clone)]
pub struct VlessInbound {
    pub users: Arc<UserManager>,
    pub decryption: String,
    pub enc: Option<Arc<crate::proto::vless_encryption::ServerInstance>>,
    pub fallbacks: Vec<crate::fallback::FallbackConfig>,
}

#[derive(Clone, Debug)]
pub struct VlessClientConfig {
    pub server: Destination,
    pub uuid: String,
    pub flow: String,
    pub email: String,
    pub level: u32,
    pub encryption: String,
    pub enc: Option<Arc<crate::proto::vless_encryption::ClientState>>,
    pub testpre: u32,
    pub testseed: Vec<u32>,
    pub reverse: Option<crate::users::VlessReverseConfig>,
}

pub fn parse_uuid(s: &str) -> Result<[u8; 16], String> {
    let u = uuid::Uuid::parse_str(s.trim()).map_err(|e| format!("invalid uuid '{s}': {e}"))?;
    Ok(*u.as_bytes())
}

pub fn normalize_uuid(s: &str) -> Result<String, String> {
    let u = uuid::Uuid::parse_str(s.trim()).map_err(|e| format!("invalid uuid '{s}': {e}"))?;
    Ok(u.hyphenated().to_string())
}

pub fn uuid_to_string(bytes: &[u8; 16]) -> String {
    uuid::Uuid::from_bytes(*bytes).hyphenated().to_string()
}

fn encode_addons(flow: &str) -> Vec<u8> {
    if flow != "xtls-rprx-vision" {
        return vec![0u8];
    }
    let b = flow.as_bytes();
    let mut proto = Vec::with_capacity(b.len() + 4);
    proto.push(0x0a);
    if b.len() < 0x80 {
        proto.push(b.len() as u8);
    } else {
        proto.push(((b.len() & 0x7f) as u8) | 0x80);
        proto.push((b.len() >> 7) as u8);
    }
    proto.extend_from_slice(b);
    let mut out = Vec::with_capacity(proto.len() + 1);
    out.push(proto.len() as u8);
    out.extend_from_slice(&proto);
    out
}

fn decode_addons_flow(data: &[u8]) -> Result<String, String> {
    let mut i = 0usize;
    let mut flow = String::new();
    while i < data.len() {
        let tag = data[i];
        i += 1;
        let wire = tag & 0x07;
        match wire {
            0 => {
                while i < data.len() && (data[i] & 0x80) != 0 {
                    i += 1;
                }
                i += 1;
            }
            1 => i += 8,
            5 => i += 4,
            2 => {
                let (len, ni) = read_varint(data, i)?;
                i = ni;
                if len > data.len() - i {
                    return Err("truncated addons field".to_string());
                }
                if (tag >> 3) == 1 {
                    flow = String::from_utf8_lossy(&data[i..i + len]).to_string();
                }
                i += len;
            }
            _ => return Err(format!("unsupported addons wire type {wire}")),
        }
    }
    Ok(flow)
}

pub fn read_varint(data: &[u8], mut i: usize) -> Result<(usize, usize), String> {
    let mut val = 0usize;
    let mut shift = 0;
    loop {
        if i >= data.len() {
            return Err("truncated varint".to_string());
        }
        let b = data[i];
        i += 1;
        val |= ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, i));
        }
        shift += 7;
        if shift > 63 {
            return Err("varint overflow".to_string());
        }
    }
}

pub fn write_uuid_addr(out: &mut Vec<u8>, addr: &Address, port: u16) {
    out.extend_from_slice(&port.to_be_bytes());
    match addr {
        Address::Ip(IpAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        Address::Ip(IpAddr::V6(v6)) => {
            out.push(3);
            out.extend_from_slice(&v6.octets());
        }
        Address::Domain(d) => {
            let b = d.as_bytes();
            let len = b.len().min(255);
            out.push(2);
            out.push(len as u8);
            out.extend_from_slice(&b[..len]);
        }
    }
}

pub async fn read_vless_addr<R: tokio::io::AsyncRead + Unpin>(stream: &mut R) -> Result<(Address, u16), String> {
    let mut port_b = [0u8; 2];
    stream
        .read_exact(&mut port_b)
        .await
        .map_err(|e| format!("failed to read vless port: {e}"))?;
    let port = u16::from_be_bytes(port_b);
    let mut atyp = [0u8; 1];
    stream
        .read_exact(&mut atyp)
        .await
        .map_err(|e| format!("failed to read vless address type: {e}"))?;
    let addr = match atyp[0] {
        1 => {
            let mut b = [0u8; 4];
            stream
                .read_exact(&mut b)
                .await
                .map_err(|e| e.to_string())?;
            Address::Ip(IpAddr::V4(Ipv4Addr::from(b)))
        }
        2 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| e.to_string())?;
            let mut b = vec![0u8; len[0] as usize];
            stream
                .read_exact(&mut b)
                .await
                .map_err(|e| e.to_string())?;
            Address::Domain(String::from_utf8_lossy(&b).to_string())
        }
        3 => {
            let mut b = [0u8; 16];
            stream
                .read_exact(&mut b)
                .await
                .map_err(|e| e.to_string())?;
            Address::Ip(IpAddr::V6(Ipv6Addr::from(b)))
        }
        other => return Err(format!("invalid vless address type {other}")),
    };
    Ok((addr, port))
}

pub async fn handle_inbound(
    app: Arc<App>,
    tag: &str,
    cfg: &VlessInbound,
    stream: BoxedStream,
    peer: SocketAddr,
    tls: Option<&crate::transport::TlsInfo>,
    local: SocketAddr,
) -> Result<(), String> {
    if !cfg.decryption.is_empty() && cfg.decryption != "none" && cfg.enc.is_none() {
        return Err(format!("vless inbound unsupported decryption: {}", cfg.decryption));
    }
    let handshake_timeout = app
        .policy
        .user_policy(0)
        .handshake
        .max(std::time::Duration::from_secs(5));
    let tls_active = tls.is_some();
    let has_vless_enc = cfg.enc.is_some();
    let stream: BoxedStream = if let Some(inst) = cfg.enc.clone() {
        tokio::time::timeout(
            handshake_timeout,
            crate::proto::vless_encryption::server_handshake(stream, inst),
        )
        .await
        .map_err(|_| "vless encryption handshake timed out".to_string())??
    } else {
        stream
    };
    let mut tee = crate::fallback::TeeStream::new(stream);
    let parsed: Result<(std::sync::Arc<crate::users::UserEntry>, String, u8, Destination, [u8; 16]), String> =
        match tokio::time::timeout(handshake_timeout, async {
            let mut ver = [0u8; 1];
            tee.read_exact(&mut ver)
                .await
                .map_err(|e| format!("failed to read vless version: {e}"))?;
            if ver[0] != 0 {
                return Err(format!("invalid vless request version {}", ver[0]));
            }
            let mut id = [0u8; 16];
            tee.read_exact(&mut id)
                .await
                .map_err(|e| format!("failed to read vless user id: {e}"))?;
            let uuid_str = uuid_to_string(&id);
            let user = cfg
                .users
                .find_by_id(&uuid_str)
                .ok_or_else(|| format!("invalid vless user id {uuid_str}"))?;
            let mut addons_len = [0u8; 1];
            tee.read_exact(&mut addons_len)
                .await
                .map_err(|e| format!("failed to read vless addons length: {e}"))?;
            let flow = if addons_len[0] > 0 {
                let mut b = vec![0u8; addons_len[0] as usize];
                tee.read_exact(&mut b)
                    .await
                    .map_err(|e| format!("failed to read vless addons: {e}"))?;
                decode_addons_flow(&b)?
            } else {
                String::new()
            };
            let mut cmd = [0u8; 1];
            tee.read_exact(&mut cmd)
                .await
                .map_err(|e| format!("failed to read vless command: {e}"))?;
            let target = match cmd[0] {
                3 => Destination::new(Address::Domain("v1.mux.cool".to_string()), 0),
                4 => Destination::new(Address::Domain("v1.rvs.cool".to_string()), 0),
                _ => {
                    let (addr, port) = read_vless_addr(&mut tee).await?;
                    Destination::new(addr, port)
                }
            };
            let account_flow = user.flow.clone();
            match flow.as_str() {
                "" => {
                    if account_flow == "xtls-rprx-vision" && cmd[0] == 1 {
                        return Err(format!(
                            "account {} rejects empty flow while flow is xtls-rprx-vision",
                            user.email
                        ));
                    }
                }
                "xtls-rprx-vision" => {
                    if account_flow != flow {
                        return Err(format!(
                            "account {} is not able to use flow {}",
                            user.email, flow
                        ));
                    }
                    if !tls_active && !has_vless_enc {
                        return Err("xtls-rprx-vision requires TLS, REALITY, or VLESS encryption".to_string());
                    }
                    if cmd[0] == 2 {
                        return Err("xtls-rprx-vision does not support UDP".to_string());
                    }
                }
                other => return Err(format!("unknown vless request flow {other}")),
            }
            Ok((user, flow, cmd[0], target, id))
        })
        .await
        {
            Ok(r) => r,
            Err(_) => Err("vless request header read timed out".to_string()),
        };
    let (user, flow, cmd, target, id) = match parsed {
        Ok(v) => v,
        Err(e) => {
            if !cfg.fallbacks.is_empty() {
                let mut tee = tee;
                tee.gather_prefix(64).await;
                return crate::fallback::run_fallback(&cfg.fallbacks, tls, tee, peer, local).await;
            }
            return Err(e);
        }
    };
    tee.stop_recording();
    let mut stream: BoxedStream = tee.into_inner();
    let vless_route = u16::from_be_bytes([id[6], id[7]]);

    if user.reverse.is_some() && cmd != 4 {
        return Err(format!(
            "for safety reasons, user {} is not allowed to use forward proxy",
            user.id
        ));
    }

    // Send response header immediately: version 0, addons length 0.
    stream
        .write_all(&[0u8, 0u8])
        .await
        .map_err(|e| format!("failed to write vless response header: {e}"))?;

    match cmd {
        1 => {
            let client: BoxedStream = if flow == "xtls-rprx-vision" {
                Box::new(crate::proto::vision::VisionStream::new_server(
                    stream,
                    id,
                    &user.testseed,
                ))
            } else {
                stream
            };
            app.handle_tcp(
                tag,
                "vless",
                Some(user.email.clone()),
                peer,
                local,
                vless_route,
                target,
                client,
                Vec::new(),
            )
            .await;
            Ok(())
        }
        2 => {
            let (mut reader, mut writer) = packet_parts(stream);
            app.handle_udp_packets(
                tag,
                "vless",
                Some(user.email.clone()),
                peer,
                local,
                vless_route,
                target,
                &mut *reader,
                &mut *writer,
            )
            .await
        }
        3 => {
            let client: BoxedStream = if flow == "xtls-rprx-vision" {
                Box::new(crate::proto::vision::VisionStream::new_server(
                    stream,
                    id,
                    &user.testseed,
                ))
            } else {
                stream
            };
            app.handle_xudp_mux(
                tag,
                "vless",
                Some(user.email.clone()),
                peer,
                local,
                vless_route,
                client,
                flow == "xtls-rprx-vision" || (user.flow == "xtls-rprx-vision" && flow.is_empty()),
            )
            .await
        }
        4 => {
            let Some(reverse) = user.reverse.as_ref() else {
                return Err(format!(
                    "reverse: user {} is not allowed to create reverse proxy",
                    user.id
                ));
            };
            let reverse_tag = reverse.tag.clone();
            let client: BoxedStream = if flow == "xtls-rprx-vision" {
                Box::new(crate::proto::vision::VisionStream::new_server(
                    stream,
                    id,
                    &user.testseed,
                ))
            } else {
                stream
            };
            app.handle_reverse_inbound(&reverse_tag, client).await
        }
        other => Err(format!("invalid vless command {other}")),
    }
}

pub struct VlessPacketReader {
    inner: ReadHalf<BoxedStream>,
}

impl VlessPacketReader {
    async fn read_next(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            let mut lb = [0u8; 2];
            match self.inner.read_exact(&mut lb).await {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(e),
            }
            let len = u16::from_be_bytes(lb) as usize;
            if len == 0 {
                continue;
            }
            let mut payload = vec![0u8; len];
            self.inner.read_exact(&mut payload).await?;
            return Ok(Some(payload));
        }
    }
}

impl crate::app::PacketReader for VlessPacketReader {
    fn read_packet<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = io::Result<Option<Vec<u8>>>> + Send + 'a>> {
        Box::pin(self.read_next())
    }
}

pub struct VlessPacketWriter {
    inner: WriteHalf<BoxedStream>,
}

impl VlessPacketWriter {
    async fn write_next(&mut self, data: &[u8]) -> io::Result<()> {
        if data.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "vless udp packet too large",
            ));
        }
        let mut frame = Vec::with_capacity(2 + data.len());
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
        self.inner.write_all(&frame).await?;
        self.inner.flush().await?;
        Ok(())
    }
}

impl crate::app::PacketWriter for VlessPacketWriter {
    fn write_packet<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(self.write_next(data))
    }
}

pub fn packet_parts(
    stream: BoxedStream,
) -> (
    Box<dyn crate::app::PacketReader>,
    Box<dyn crate::app::PacketWriter>,
) {
    let (r, w) = tokio::io::split(stream);
    (
        Box::new(VlessPacketReader { inner: r }),
        Box::new(VlessPacketWriter { inner: w }),
    )
}

pub async fn dial_udp(
    mut stream: BoxedStream,
    cfg: &VlessClientConfig,
    target: &Destination,
) -> Result<
    (
        Box<dyn crate::app::PacketReader>,
        Box<dyn crate::app::PacketWriter>,
    ),
    String,
> {
    let id = parse_uuid(&cfg.uuid)?;
    if let Some(state) = cfg.enc.clone() {
        stream = crate::proto::vless_encryption::client_handshake(stream, state).await?;
    }
    let mut flow = cfg.flow.as_str();
    if let Some(stripped) = flow.strip_suffix("-udp443") {
        flow = stripped;
    }
    if flow == "xtls-rprx-vision" {
        return Err("VLESS xtls-rprx-vision UDP requires mux".to_string());
    }
    let mut hdr = Vec::with_capacity(64);
    hdr.push(0u8);
    hdr.extend_from_slice(&id);
    hdr.extend_from_slice(&encode_addons(flow));
    hdr.push(2u8);
    write_uuid_addr(&mut hdr, &target.address, target.port);
    stream
        .write_all(&hdr)
        .await
        .map_err(|e| format!("failed to write vless udp request header: {e}"))?;
    let wrapped: BoxedStream = Box::new(crate::proto::stream::VlessClientStream::new(stream));
    Ok(packet_parts(wrapped))
}

pub async fn dial(
    mut stream: BoxedStream,
    cfg: &VlessClientConfig,
    target: &Destination,
) -> Result<BoxedStream, String> {
    let id = parse_uuid(&cfg.uuid)?;
    if let Some(state) = cfg.enc.clone() {
        stream = crate::proto::vless_encryption::client_handshake(stream, state).await?;
    }
    let mut flow = cfg.flow.as_str();
    if let Some(stripped) = flow.strip_suffix("-udp443") {
        flow = stripped;
    }
    let mut hdr = Vec::with_capacity(64);
    hdr.push(0u8);
    hdr.extend_from_slice(&id);
    hdr.extend_from_slice(&encode_addons(flow));
    hdr.push(1u8);
    write_uuid_addr(&mut hdr, &target.address, target.port);
    stream
        .write_all(&hdr)
        .await
        .map_err(|e| format!("failed to write vless request header: {e}"))?;
    if flow == "xtls-rprx-vision" {
        return Ok(Box::new(crate::proto::vision::VisionStream::new_client(
            stream,
            id,
            &cfg.testseed,
        )));
    }
    Ok(Box::new(crate::proto::stream::VlessClientStream::new(stream)))
}

pub async fn dial_mux(
    mut stream: BoxedStream,
    cfg: &VlessClientConfig,
) -> Result<BoxedStream, String> {
    let id = parse_uuid(&cfg.uuid)?;
    if let Some(state) = cfg.enc.clone() {
        stream = crate::proto::vless_encryption::client_handshake(stream, state).await?;
    }
    let mut flow = cfg.flow.as_str();
    if let Some(stripped) = flow.strip_suffix("-udp443") {
        flow = stripped;
    }
    let mut hdr = Vec::with_capacity(24);
    hdr.push(0u8);
    hdr.extend_from_slice(&id);
    hdr.extend_from_slice(&encode_addons(flow));
    hdr.push(3u8);
    stream
        .write_all(&hdr)
        .await
        .map_err(|e| format!("failed to write vless mux request header: {e}"))?;
    if flow == "xtls-rprx-vision" {
        return Ok(Box::new(crate::proto::vision::VisionStream::new_client(
            stream,
            id,
            &cfg.testseed,
        )));
    }
    Ok(Box::new(crate::proto::stream::VlessClientStream::new(stream)))
}

pub async fn dial_reverse(
    mut stream: BoxedStream,
    cfg: &VlessClientConfig,
) -> Result<BoxedStream, String> {
    let id = parse_uuid(&cfg.uuid)?;
    if let Some(state) = cfg.enc.clone() {
        stream = crate::proto::vless_encryption::client_handshake(stream, state).await?;
    }
    let mut flow = cfg.flow.as_str();
    if let Some(stripped) = flow.strip_suffix("-udp443") {
        flow = stripped;
    }
    let mut hdr = Vec::with_capacity(24);
    hdr.push(0u8);
    hdr.extend_from_slice(&id);
    hdr.extend_from_slice(&encode_addons(flow));
    hdr.push(4u8);
    stream
        .write_all(&hdr)
        .await
        .map_err(|e| format!("failed to write vless reverse request header: {e}"))?;
    if flow == "xtls-rprx-vision" {
        return Ok(Box::new(crate::proto::vision::VisionStream::new_client(
            stream,
            id,
            &cfg.testseed,
        )));
    }
    Ok(Box::new(crate::proto::stream::VlessClientStream::new(stream)))
}
