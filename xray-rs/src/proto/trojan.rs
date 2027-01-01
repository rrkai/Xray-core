use crate::app::App;
use crate::net::{Address, Destination};
use crate::proxy::BoxedStream;
use crate::users::UserManager;
use sha2::{Digest, Sha224};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::future::Future;
use std::io;
use std::pin::Pin;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};

#[derive(Clone)]
pub struct TrojanInbound {
    pub users: Arc<UserManager>,
    pub fallbacks: Vec<crate::fallback::FallbackConfig>,
}

#[derive(Clone, Debug)]
pub struct TrojanClientConfig {
    pub server: Destination,
    pub password: String,
    pub email: String,
    pub level: u32,
}

pub fn sha224_key_hex(password: &str) -> String {
    let digest = Sha224::digest(password.as_bytes());
    crate::util::hex_encode(&digest)
}

pub fn write_addr(out: &mut Vec<u8>, addr: &Address, port: u16) {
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

pub async fn read_addr_from<R: tokio::io::AsyncRead + Unpin>(stream: &mut R) -> Result<(Address, u16), String> {
    let mut atyp = [0u8; 1];
    match stream.read(&mut atyp).await {
        Ok(0) => return Err("trojan eof before address".to_string()),
        Ok(_) => {}
        Err(e) => return Err(format!("trojan address io error: {e}")),
    }
    let addr = match atyp[0] {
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
        other => return Err(format!("invalid trojan address type {other}")),
    };
    let mut port_b = [0u8; 2];
    stream
        .read_exact(&mut port_b)
        .await
        .map_err(|e| e.to_string())?;
    Ok((addr, u16::from_be_bytes(port_b)))
}

pub async fn handle_inbound(
    app: Arc<App>,
    tag: &str,
    cfg: &TrojanInbound,
    stream: BoxedStream,
    peer: SocketAddr,
    tls: Option<&crate::transport::TlsInfo>,
    local: SocketAddr,
) -> Result<(), String> {
    let mut tee = crate::fallback::TeeStream::new(stream);
    let hs_timeout = app.policy.user_policy(0).handshake;
    let hs_timeout = if hs_timeout.is_zero() { std::time::Duration::from_secs(60) } else { hs_timeout };
    let parsed_fut = async {
        let mut hash = [0u8; 56];
        tee.read_exact(&mut hash)
            .await
            .map_err(|e| format!("failed to read trojan user hash: {e}"))?;
        let hash_str = std::str::from_utf8(&hash)
            .map_err(|_| "invalid trojan user hash".to_string())?
            .to_ascii_lowercase();
        let user = cfg
            .users
            .find_by_id(&hash_str)
            .ok_or_else(|| "not a valid trojan user".to_string())?;
        let mut crlf = [0u8; 2];
        tee.read_exact(&mut crlf)
            .await
            .map_err(|e| e.to_string())?;
        if &crlf != b"\r\n" {
            return Err("invalid trojan request".to_string());
        }
        let mut cmd = [0u8; 1];
        tee.read_exact(&mut cmd)
            .await
            .map_err(|e| e.to_string())?;
        let (addr, port) = read_addr_from(&mut tee).await?;
        let mut end = [0u8; 2];
        tee.read_exact(&mut end)
            .await
            .map_err(|e| e.to_string())?;
        if &end != b"\r\n" {
            return Err("invalid trojan request terminator".to_string());
        }
        Ok((user, cmd[0], Destination::new(addr, port)))
    };
    let parsed = match tokio::time::timeout(hs_timeout, parsed_fut).await {
        Ok(r) => r,
        Err(_) => Err("trojan request header read timed out".to_string()),
    };
    let (user, cmd, target) = match parsed {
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
    let stream: BoxedStream = Box::new(tee);
    match cmd {
        1 => {
            app.handle_tcp(
                tag,
                "trojan",
                Some(user.email.clone()),
                peer,
                local,
                0,
                target,
                stream,
                Vec::new(),
            )
            .await;
            Ok(())
        }
        3 => {
            app.handle_udp_stream(
                tag,
                "trojan",
                Some(user.email.clone()),
                peer,
                local,
                0,
                target,
                crate::app::UdpStreamFraming::TrojanAddr,
                stream,
            )
            .await
        }
        other => Err(format!("invalid trojan command {other}")),
    }
}

pub struct TrojanPacketReader {
    inner: ReadHalf<BoxedStream>,
}

impl TrojanPacketReader {
    async fn read_next(&mut self) -> io::Result<Option<Vec<u8>>> {
        let (_addr, _port) = match read_addr_from(&mut self.inner).await {
            Ok(v) => v,
            Err(e) if e.contains("trojan eof before address") => {
                return Ok(None);
            }
            Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
        };
        let mut lb = [0u8; 2];
        self.inner.read_exact(&mut lb).await?;
        let len = u16::from_be_bytes(lb) as usize;
        let mut crlf = [0u8; 2];
        self.inner.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid trojan udp packet terminator",
            ));
        }
        let mut payload = vec![0u8; len];
        self.inner.read_exact(&mut payload).await?;
        Ok(Some(payload))
    }
}

impl crate::app::PacketReader for TrojanPacketReader {
    fn read_packet<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = io::Result<Option<Vec<u8>>>> + Send + 'a>> {
        Box::pin(self.read_next())
    }
}

pub struct TrojanPacketWriter {
    inner: WriteHalf<BoxedStream>,
    target: Destination,
}

impl TrojanPacketWriter {
    async fn write_next(&mut self, data: &[u8]) -> io::Result<()> {
        if data.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "trojan udp packet too large",
            ));
        }
        let mut frame = Vec::with_capacity(32 + data.len());
        write_addr(&mut frame, &self.target.address, self.target.port);
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(data);
        self.inner.write_all(&frame).await?;
        self.inner.flush().await?;
        Ok(())
    }
}

impl crate::app::PacketWriter for TrojanPacketWriter {
    fn write_packet<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(self.write_next(data))
    }
}

pub async fn dial_udp(
    mut stream: BoxedStream,
    cfg: &TrojanClientConfig,
    target: &Destination,
) -> Result<
    (
        Box<dyn crate::app::PacketReader>,
        Box<dyn crate::app::PacketWriter>,
    ),
    String,
> {
    let key = sha224_key_hex(&cfg.password);
    let mut hdr = Vec::with_capacity(64);
    hdr.extend_from_slice(key.as_bytes());
    hdr.extend_from_slice(b"\r\n");
    hdr.push(3u8);
    write_addr(&mut hdr, &target.address, target.port);
    hdr.extend_from_slice(b"\r\n");
    stream
        .write_all(&hdr)
        .await
        .map_err(|e| format!("failed to write trojan udp header: {e}"))?;
    let (r, w) = tokio::io::split(stream);
    Ok((
        Box::new(TrojanPacketReader { inner: r }),
        Box::new(TrojanPacketWriter {
            inner: w,
            target: target.clone(),
        }),
    ))
}

pub async fn dial(
    mut stream: BoxedStream,
    cfg: &TrojanClientConfig,
    target: &Destination,
) -> Result<BoxedStream, String> {
    let key = sha224_key_hex(&cfg.password);
    let mut hdr = Vec::with_capacity(64);
    hdr.extend_from_slice(key.as_bytes());
    hdr.extend_from_slice(b"\r\n");
    hdr.push(1u8);
    write_addr(&mut hdr, &target.address, target.port);
    hdr.extend_from_slice(b"\r\n");
    stream
        .write_all(&hdr)
        .await
        .map_err(|e| format!("failed to write trojan header: {e}"))?;
    Ok(stream)
}
