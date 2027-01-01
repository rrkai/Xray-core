use crate::app::App;
use crate::crypto::{AeadCipher, SsCipherKind};
use crate::net::{Address, Destination};
use crate::proto::kdf::{vmess_kdf, vmess_kdf16};
use crate::proxy::BoxedStream;
use crate::users::UserManager;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

#[derive(Clone)]
pub struct VmessInbound {
    pub users: Arc<UserManager>,
    pub replay: Arc<Mutex<HashMap<[u8; 16], Instant>>>,
}

impl VmessInbound {
    pub fn new(users: Arc<UserManager>) -> Self {
        Self {
            users,
            replay: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

#[derive(Clone, Debug)]
pub struct VmessClientConfig {
    pub server: Destination,
    pub uuid: String,
    pub security: String,
    pub experiments: String,
    pub email: String,
    pub level: u32,
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for b in data {
        h ^= *b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffffffff;
    for b in data {
        crc ^= *b as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb88320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn aes_ecb_encrypt(key: &[u8], block: &[u8; 16]) -> Result<[u8; 16], String> {
    let cipher = aes::Aes128::new_from_slice(key).map_err(|e| format!("aes key error: {e}"))?;
    let mut b = GenericArray::clone_from_slice(block);
    cipher.encrypt_block(&mut b);
    let mut out = [0u8; 16];
    out.copy_from_slice(&b);
    Ok(out)
}

fn aes_ecb_decrypt(key: &[u8], block: &[u8; 16]) -> Result<[u8; 16], String> {
    let cipher = aes::Aes128::new_from_slice(key).map_err(|e| format!("aes key error: {e}"))?;
    let mut b = GenericArray::clone_from_slice(block);
    cipher.decrypt_block(&mut b);
    let mut out = [0u8; 16];
    out.copy_from_slice(&b);
    Ok(out)
}

pub fn vmess_cmd_key(uuid_bytes: &[u8; 16]) -> [u8; 16] {
    let mut input = Vec::with_capacity(16 + 36);
    input.extend_from_slice(uuid_bytes);
    input.extend_from_slice(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    let digest = crate::crypto::ss_md5(&input);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

fn create_auth_id(cmd_key: &[u8; 16], time: i64) -> Result<[u8; 16], String> {
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&time.to_be_bytes());
    rand::thread_rng().fill_bytes(&mut buf[8..12]);
    let crc = crc32_ieee(&buf[..12]);
    buf[12..16].copy_from_slice(&crc.to_be_bytes());
    let key = vmess_kdf16(cmd_key, &[b"AES Auth ID Encryption"]);
    aes_ecb_encrypt(&key, &buf)
}


fn nonce12(v: &[u8]) -> [u8; 12] {
    let mut n = [0u8; 12];
    n.copy_from_slice(&v[..12]);
    n
}

fn seal_vmess_aead_header(cmd_key: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let auth_id = create_auth_id(cmd_key, now)?;
    let mut conn_nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut conn_nonce);
    let auth_slice: &[u8] = &auth_id;
    let nonce_slice: &[u8] = &conn_nonce;

    let len_key = vmess_kdf16(
        cmd_key,
        &[
            b"VMess Header AEAD Key_Length",
            auth_slice,
            nonce_slice,
        ],
    );
    let len_nonce = vmess_kdf(
        cmd_key,
        &[
            b"VMess Header AEAD Nonce_Length",
            auth_slice,
            nonce_slice,
        ],
    );
    let len_cipher = AeadCipher::new(SsCipherKind::Aes128Gcm, &len_key)?;
    let len_val = data.len() as u16;
    let len_ct = len_cipher.seal_aad(&nonce12(&len_nonce), &len_val.to_be_bytes(), auth_slice)?;

    let payload_key = vmess_kdf16(
        cmd_key,
        &[b"VMess Header AEAD Key", auth_slice, nonce_slice],
    );
    let payload_nonce = vmess_kdf(
        cmd_key,
        &[b"VMess Header AEAD Nonce", auth_slice, nonce_slice],
    );
    let payload_cipher = AeadCipher::new(SsCipherKind::Aes128Gcm, &payload_key)?;
    let payload_ct =
        payload_cipher.seal_aad(&nonce12(&payload_nonce), data, auth_slice)?;

    let mut out = Vec::with_capacity(16 + 18 + 8 + payload_ct.len());
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&len_ct);
    out.extend_from_slice(&conn_nonce);
    out.extend_from_slice(&payload_ct);
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VmSecurity {
    None,
    AesGcm,
    ChaCha,
}

fn parse_security_byte(b: u8) -> Result<VmSecurity, String> {
    match b {
        3 => Ok(VmSecurity::AesGcm),
        4 => Ok(VmSecurity::ChaCha),
        5 | 6 => Ok(VmSecurity::None),
        other => Err(format!("unknown vmess security type {other}")),
    }
}

fn generate_chacha_key(b: &[u8]) -> [u8; 32] {
    let first = crate::crypto::ss_md5(b);
    let second = crate::crypto::ss_md5(&first[..16]);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first[..16]);
    out[16..].copy_from_slice(&second[..16]);
    out
}

struct ChunkNonce {
    base: [u8; 16],
    count: u16,
}

impl ChunkNonce {
    fn new(iv: &[u8; 16]) -> Self {
        Self {
            base: *iv,
            count: 0,
        }
    }
    fn next(&mut self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n.copy_from_slice(&self.base[..12]);
        let c = self.count.to_be_bytes();
        n[0] = c[0];
        n[1] = c[1];
        self.count = self.count.wrapping_add(1);
        n
    }
}

struct ShakeState {
    reader: Box<dyn XofReader + Send>,
}

impl ShakeState {
    fn new(seed: &[u8; 16]) -> Self {
        let mut h = sha3::Shake128::default();
        h.update(seed);
        Self {
            reader: Box::new(h.finalize_xof()),
        }
    }
    fn next_u16(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.reader.read(&mut b);
        u16::from_be_bytes(b)
    }
}

struct BodyCrypto {
    sec: VmSecurity,
    chunk_stream: bool,
    chunk_masking: bool,
    global_padding: bool,
    auth_len: bool,
    aead: Option<AeadCipher>,
    len_aead: Option<AeadCipher>,
    nonce: ChunkNonce,
    len_nonce: ChunkNonce,
    shake: Option<ShakeState>,
    field_len: usize,
    max_chunk: usize,
}

impl BodyCrypto {
    fn new(
        sec: VmSecurity,
        option: u8,
        key16: &[u8; 16],
        iv16: &[u8; 16],
        auth_len_key: &[u8; 16],
        auth_len_iv: &[u8; 16],
    ) -> Result<Self, String> {
        let chunk_stream = sec != VmSecurity::None || (option & 0x01) != 0;
        let chunk_masking = (option & 0x04) != 0;
        let global_padding = (option & 0x08) != 0;
        let auth_len = (option & 0x10) != 0;
        if global_padding && !chunk_masking {
            return Err("invalid option: RequestOptionGlobalPadding".to_string());
        }
        if sec == VmSecurity::None && !chunk_stream {
            return Ok(Self {
                sec,
                chunk_stream: false,
                chunk_masking: false,
                global_padding: false,
                auth_len: false,
                aead: None,
                len_aead: None,
                nonce: ChunkNonce::new(iv16),
                len_nonce: ChunkNonce::new(iv16),
                shake: None,
                field_len: 2,
                max_chunk: 8192,
            });
        }
        let (aead, len_aead, field_len) = match sec {
            VmSecurity::None => (None, None, 2usize),
            VmSecurity::AesGcm => {
                let a = AeadCipher::new(SsCipherKind::Aes128Gcm, key16)?;
                let l = if auth_len {
                    let lk = vmess_kdf16(auth_len_key, &[b"auth_len"]);
                    Some(AeadCipher::new(SsCipherKind::Aes128Gcm, &lk)?)
                } else {
                    None
                };
                (Some(a), l, if auth_len { 18 } else { 2 })
            }
            VmSecurity::ChaCha => {
                let k32 = generate_chacha_key(key16);
                let a = AeadCipher::new(SsCipherKind::Chacha20Poly1305, &k32)?;
                let l = if auth_len {
                    let lk = vmess_kdf16(auth_len_key, &[b"auth_len"]);
                    let lk32 = generate_chacha_key(&lk);
                    Some(AeadCipher::new(SsCipherKind::Chacha20Poly1305, &lk32)?)
                } else {
                    None
                };
                (Some(a), l, if auth_len { 18 } else { 2 })
            }
        };
        let shake = if chunk_masking {
            Some(ShakeState::new(iv16))
        } else {
            None
        };
        let max_chunk = if sec == VmSecurity::None {
            8192
        } else {
            8192usize
                .saturating_sub(16)
                .saturating_sub(field_len)
                .saturating_sub(if global_padding { 64 } else { 0 })
        };
        Ok(Self {
            sec,
            chunk_stream,
            chunk_masking,
            global_padding,
            auth_len,
            aead,
            len_aead,
            nonce: ChunkNonce::new(iv16),
            len_nonce: ChunkNonce::new(auth_len_iv),
            shake,
            field_len,
            max_chunk,
        })
    }

    fn is_raw(&self) -> bool {
        self.sec == VmSecurity::None && !self.chunk_stream
    }

    fn encode_chunk(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        if self.sec == VmSecurity::None {
            let size = payload.len() as u16;
            let field = if self.chunk_masking {
                let mask = self.shake.as_mut().unwrap().next_u16();
                (size ^ mask).to_be_bytes().to_vec()
            } else {
                size.to_be_bytes().to_vec()
            };
            let mut out = field;
            out.extend_from_slice(payload);
            return Ok(out);
        }
        let mut padding = 0usize;
        if self.global_padding {
            padding = (self.shake.as_mut().unwrap().next_u16() % 64) as usize;
        }
        let total_size = payload.len() + 16 + padding;
        let field = if self.auth_len {
            let pl = (payload.len() + padding) as u16;
            let n = self.len_nonce.next();
            self.len_aead
                .as_ref()
                .unwrap()
                .seal(&n, &pl.to_be_bytes())?
        } else if self.chunk_masking {
            let mask = self.shake.as_mut().unwrap().next_u16();
            ((total_size as u16) ^ mask).to_be_bytes().to_vec()
        } else {
            (total_size as u16).to_be_bytes().to_vec()
        };
        let nonce = self.nonce.next();
        let ct = self.aead.as_ref().unwrap().seal(&nonce, payload)?;
        let mut out = Vec::with_capacity(field.len() + ct.len() + padding);
        out.extend_from_slice(&field);
        out.extend_from_slice(&ct);
        if padding > 0 {
            let mut pad = vec![0u8; padding];
            rand::thread_rng().fill_bytes(&mut pad);
            out.extend_from_slice(&pad);
        }
        Ok(out)
    }

    fn decode_field(&mut self, field: &[u8]) -> Result<(usize, usize, bool), String> {
        if self.sec == VmSecurity::None {
            let raw = u16::from_be_bytes([field[0], field[1]]);
            let size = if self.chunk_masking {
                raw ^ self.shake.as_mut().unwrap().next_u16()
            } else {
                raw
            } as usize;
            return Ok((size, 0, size == 0));
        }
        let mut padding = 0usize;
        if self.global_padding {
            padding = (self.shake.as_mut().unwrap().next_u16() % 64) as usize;
        }
        let total = if self.auth_len {
            let n = self.len_nonce.next();
            let pt = self.len_aead.as_ref().unwrap().open(&n, field)?;
            if pt.len() != 2 {
                return Err("invalid vmess authenticated length".to_string());
            }
            u16::from_be_bytes([pt[0], pt[1]]) as usize + 16
        } else if self.chunk_masking {
            let raw = u16::from_be_bytes([field[0], field[1]]);
            (raw ^ self.shake.as_mut().unwrap().next_u16()) as usize
        } else {
            u16::from_be_bytes([field[0], field[1]]) as usize
        };
        if total < 16 + padding {
            return Err("invalid vmess chunk size".to_string());
        }
        let eof = total == 16 + padding;
        Ok((total, padding, eof))
    }
}

enum RState {
    NeedField,
    NeedPayload { size: usize, padding: usize },
    Eof,
}

struct ResponseInit {
    len_cipher: AeadCipher,
    len_nonce: [u8; 12],
    hdr_cipher: AeadCipher,
    hdr_nonce: [u8; 12],
    expected: u8,
    sec: VmSecurity,
    option: u8,
    body_key: [u8; 16],
    body_iv: [u8; 16],
    auth_len_key: [u8; 16],
    auth_len_iv: [u8; 16],
}

impl ResponseInit {
    fn new(
        body_key: [u8; 16],
        body_iv: [u8; 16],
        expected: u8,
        sec: VmSecurity,
        option: u8,
        auth_len_key: [u8; 16],
        auth_len_iv: [u8; 16],
    ) -> Result<Self, String> {
        let lk = vmess_kdf16(&body_key, &[b"AEAD Resp Header Len Key"]);
        let liv = vmess_kdf(&body_iv, &[b"AEAD Resp Header Len IV"]);
        let pk = vmess_kdf16(&body_key, &[b"AEAD Resp Header Key"]);
        let piv = vmess_kdf(&body_iv, &[b"AEAD Resp Header IV"]);
        Ok(Self {
            len_cipher: AeadCipher::new(SsCipherKind::Aes128Gcm, &lk)?,
            len_nonce: nonce12(&liv),
            hdr_cipher: AeadCipher::new(SsCipherKind::Aes128Gcm, &pk)?,
            hdr_nonce: nonce12(&piv),
            expected,
            sec,
            option,
            body_key,
            body_iv,
            auth_len_key,
            auth_len_iv,
        })
    }
}

struct VmRead {
    body: Option<BodyCrypto>,
    init: Option<ResponseInit>,
    hdr_stage: u8,
    hdr_len: usize,
    raw: Vec<u8>,
    plain: Vec<u8>,
    plain_pos: usize,
    state: RState,
    eof: bool,
}

impl VmRead {
    fn new_server(body: BodyCrypto) -> Self {
        Self {
            body: Some(body),
            init: None,
            hdr_stage: 2,
            hdr_len: 0,
            raw: Vec::new(),
            plain: Vec::new(),
            plain_pos: 0,
            state: RState::NeedField,
            eof: false,
        }
    }
    fn new_client(init: ResponseInit) -> Self {
        Self {
            body: None,
            init: Some(init),
            hdr_stage: 0,
            hdr_len: 0,
            raw: Vec::new(),
            plain: Vec::new(),
            plain_pos: 0,
            state: RState::NeedField,
            eof: false,
        }
    }

    fn try_init_body(&mut self) -> Result<bool, String> {
        if self.body.is_some() {
            return Ok(true);
        }
        let Some(init) = self.init.as_ref() else {
            return Ok(true);
        };
        if self.hdr_stage == 0 {
            if self.raw.len() < 18 {
                return Ok(false);
            }
            let ct: Vec<u8> = self.raw[..18].to_vec();
            let pt = init.len_cipher.open(&init.len_nonce, &ct)?;
            if pt.len() != 2 {
                return Err("invalid vmess response header length".to_string());
            }
            self.hdr_len = u16::from_be_bytes([pt[0], pt[1]]) as usize;
            if self.hdr_len == 0 || self.hdr_len > 8192 {
                return Err("invalid vmess response header size".to_string());
            }
            self.raw.drain(..18);
            self.hdr_stage = 1;
        }
        if self.hdr_stage == 1 {
            let need = self.hdr_len + 16;
            if self.raw.len() < need {
                return Ok(false);
            }
            let ct: Vec<u8> = self.raw[..need].to_vec();
            let pt = init.hdr_cipher.open(&init.hdr_nonce, &ct)?;
            if pt.len() != self.hdr_len || self.hdr_len < 4 {
                return Err("invalid vmess response header payload".to_string());
            }
            if pt[0] != init.expected {
                return Err(format!(
                    "unexpected vmess response header byte {} (expected {})",
                    pt[0], init.expected
                ));
            }
            self.raw.drain(..need);
            let body = BodyCrypto::new(
                init.sec,
                init.option,
                &init.body_key,
                &init.body_iv,
                &init.auth_len_key,
                &init.auth_len_iv,
            )?;
            self.body = Some(body);
            self.init = None;
            self.hdr_stage = 2;
            self.state = RState::NeedField;
        }
        Ok(true)
    }

    fn try_process(&mut self) -> Result<(), String> {
        loop {
            if self.eof {
                return Ok(());
            }
            if self.plain_pos < self.plain.len() {
                return Ok(());
            }
            let body = self.body.as_mut().ok_or("vmess body not ready")?;
            if body.is_raw() {
                return Ok(());
            }
            match &self.state {
                RState::Eof => {
                    self.eof = true;
                    return Ok(());
                }
                RState::NeedField => {
                    let flen = body.field_len;
                    if self.raw.len() < flen {
                        return Ok(());
                    }
                    let field: Vec<u8> = self.raw[..flen].to_vec();
                    let (size, padding, eof) = body.decode_field(&field)?;
                    self.raw.drain(..flen);
                    if eof {
                        self.state = RState::Eof;
                        self.eof = true;
                        return Ok(());
                    }
                    self.state = RState::NeedPayload { size, padding };
                }
                RState::NeedPayload { size, padding } => {
                    let size = *size;
                    let padding = *padding;
                    if self.raw.len() < size {
                        return Ok(());
                    }
                    let data: Vec<u8> = self.raw[..size].to_vec();
                    self.raw.drain(..size);
                    let pt = if body.sec == VmSecurity::None {
                        data
                    } else {
                        let ct_len = size - padding;
                        let n = body.nonce.next();
                        body.aead
                            .as_ref()
                            .unwrap()
                            .open(&n, &data[..ct_len])?
                    };
                    self.state = RState::NeedField;
                    if !pt.is_empty() {
                        self.plain = pt;
                        self.plain_pos = 0;
                        return Ok(());
                    }
                }
            }
        }
    }
}

enum ChunkPoll {
    NeedMore,
    Eof,
    Data(Vec<u8>),
}

impl VmRead {
    fn try_take_chunk(&mut self) -> Result<ChunkPoll, String> {
        if self.eof {
            return Ok(ChunkPoll::Eof);
        }
        loop {
            let body = self.body.as_mut().ok_or("vmess body not ready")?;
            match &self.state {
                RState::Eof => {
                    self.eof = true;
                    return Ok(ChunkPoll::Eof);
                }
                RState::NeedField => {
                    let flen = body.field_len;
                    if self.raw.len() < flen {
                        return Ok(ChunkPoll::NeedMore);
                    }
                    let field: Vec<u8> = self.raw[..flen].to_vec();
                    let (size, padding, eof) = body.decode_field(&field)?;
                    self.raw.drain(..flen);
                    if eof {
                        self.state = RState::Eof;
                        self.eof = true;
                        return Ok(ChunkPoll::Eof);
                    }
                    self.state = RState::NeedPayload { size, padding };
                }
                RState::NeedPayload { size, padding } => {
                    let size = *size;
                    let padding = *padding;
                    if self.raw.len() < size {
                        return Ok(ChunkPoll::NeedMore);
                    }
                    let data: Vec<u8> = self.raw[..size].to_vec();
                    self.raw.drain(..size);
                    let pt = if body.sec == VmSecurity::None {
                        data
                    } else {
                        let ct_len = size - padding;
                        let n = body.nonce.next();
                        body.aead
                            .as_ref()
                            .unwrap()
                            .open(&n, &data[..ct_len])?
                    };
                    self.state = RState::NeedField;
                    if !pt.is_empty() {
                        return Ok(ChunkPoll::Data(pt));
                    }
                }
            }
        }
    }
}

pub struct VmessStream {
    inner: BoxedStream,
    rd: VmRead,
    wr: BodyCrypto,
    out: Vec<u8>,
    out_pos: usize,
    accepted: Option<usize>,
    term_sent: bool,
    shutdown_done: bool,
}

impl VmessStream {
    fn new_server(inner: BoxedStream, rd: BodyCrypto, wr: BodyCrypto) -> Self {
        Self {
            inner,
            rd: VmRead::new_server(rd),
            wr,
            out: Vec::new(),
            out_pos: 0,
            accepted: None,
            term_sent: false,
            shutdown_done: false,
        }
    }
    fn new_client(inner: BoxedStream, init: ResponseInit, wr: BodyCrypto) -> Self {
        Self {
            inner,
            rd: VmRead::new_client(init),
            wr,
            out: Vec::new(),
            out_pos: 0,
            accepted: None,
            term_sent: false,
            shutdown_done: false,
        }
    }

    fn drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
            }
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.rd.body.is_none() {
                match this.rd.try_init_body() {
                    Err(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e))),
                    Ok(true) => continue,
                    Ok(false) => {
                        let mut tmp = [0u8; 4096];
                        let mut rb = ReadBuf::new(&mut tmp);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "eof reading vmess response header",
                                    )));
                                }
                                this.rd.raw.extend_from_slice(&tmp[..n]);
                                continue;
                            }
                        }
                    }
                }
            }
            let raw_mode = this
                .rd
                .body
                .as_ref()
                .map(|b| b.is_raw())
                .unwrap_or(false);
            if raw_mode {
                if !this.rd.raw.is_empty() {
                    let n = std::cmp::min(out.remaining(), this.rd.raw.len());
                    out.put_slice(&this.rd.raw[..n]);
                    this.rd.raw.drain(..n);
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.inner).poll_read(cx, out);
            }
            if let Err(e) = this.rd.try_process() {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
            }
            if this.rd.plain_pos < this.rd.plain.len() {
                let n = std::cmp::min(out.remaining(), this.rd.plain.len() - this.rd.plain_pos);
                out.put_slice(&this.rd.plain[this.rd.plain_pos..this.rd.plain_pos + n]);
                this.rd.plain_pos += n;
                if this.rd.plain_pos >= this.rd.plain.len() {
                    this.rd.plain.clear();
                    this.rd.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.rd.eof {
                return Poll::Ready(Ok(()));
            }
            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        this.rd.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.rd.raw.extend_from_slice(&tmp[..n]);
                }
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.wr.is_raw() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        loop {
            if this.out_pos < this.out.len() {
                match this.drain_out(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        if let Some(n) = this.accepted.take() {
                            return Poll::Ready(Ok(n));
                        }
                    }
                }
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let chunk = std::cmp::min(buf.len(), this.wr.max_chunk.max(1));
            let frame = this
                .wr
                .encode_chunk(&buf[..chunk])
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            this.out = frame;
            this.out_pos = 0;
            this.accepted = Some(chunk);
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.out_pos < this.out.len() {
            match this.drain_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.wr.is_raw() {
            return Pin::new(&mut this.inner).poll_shutdown(cx);
        }
        loop {
            if this.out_pos < this.out.len() {
                match this.drain_out(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        this.accepted = None;
                    }
                }
            }
            if !this.term_sent {
                this.term_sent = true;
                let frame = this
                    .wr
                    .encode_chunk(&[])
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                if !frame.is_empty() {
                    this.out = frame;
                    this.out_pos = 0;
                    continue;
                }
            }
            if !this.shutdown_done {
                this.shutdown_done = true;
            }
            return Pin::new(&mut this.inner).poll_shutdown(cx);
        }
    }
}

pub struct VmessPacketReader {
    inner: tokio::io::ReadHalf<BoxedStream>,
    rd: VmRead,
}

impl VmessPacketReader {
    fn new_server(inner: tokio::io::ReadHalf<BoxedStream>, rd: BodyCrypto) -> Self {
        Self {
            inner,
            rd: VmRead::new_server(rd),
        }
    }

    fn new_client(inner: tokio::io::ReadHalf<BoxedStream>, init: ResponseInit) -> Self {
        Self {
            inner,
            rd: VmRead::new_client(init),
        }
    }

    async fn read_packet_inner(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if self.rd.body.is_none() {
                match self.rd.try_init_body() {
                    Err(e) => {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, e))
                    }
                    Ok(true) => continue,
                    Ok(false) => {
                        let mut tmp = [0u8; 4096];
                        let n = self.inner.read(&mut tmp).await?;
                        if n == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "eof reading vmess response header",
                            ));
                        }
                        self.rd.raw.extend_from_slice(&tmp[..n]);
                        continue;
                    }
                }
            }
            let raw_mode = self
                .rd
                .body
                .as_ref()
                .map(|b| b.is_raw())
                .unwrap_or(false);
            if raw_mode {
                if !self.rd.raw.is_empty() {
                    return Ok(Some(std::mem::take(&mut self.rd.raw)));
                }
                let mut buf = vec![0u8; 65535];
                let n = self.inner.read(&mut buf).await?;
                if n == 0 {
                    return Ok(None);
                }
                buf.truncate(n);
                return Ok(Some(buf));
            }
            match self
                .rd
                .try_take_chunk()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
            {
                ChunkPoll::Data(data) => return Ok(Some(data)),
                ChunkPoll::Eof => return Ok(None),
                ChunkPoll::NeedMore => {
                    let mut tmp = [0u8; 8192];
                    let n = self.inner.read(&mut tmp).await?;
                    if n == 0 {
                        return Ok(None);
                    }
                    self.rd.raw.extend_from_slice(&tmp[..n]);
                }
            }
        }
    }
}

impl crate::app::PacketReader for VmessPacketReader {
    fn read_packet<'a>(
        &'a mut self,
    ) -> Pin<
        Box<dyn std::future::Future<Output = io::Result<Option<Vec<u8>>>> + Send + 'a>,
    > {
        Box::pin(self.read_packet_inner())
    }
}

pub struct VmessPacketWriter {
    inner: tokio::io::WriteHalf<BoxedStream>,
    wr: BodyCrypto,
}

impl VmessPacketWriter {
    fn new_server(inner: tokio::io::WriteHalf<BoxedStream>, wr: BodyCrypto) -> Self {
        Self { inner, wr }
    }

    async fn write_packet_inner(&mut self, data: &[u8]) -> io::Result<()> {
        if self.wr.is_raw() {
            self.inner.write_all(data).await?;
            self.inner.flush().await?;
            return Ok(());
        }
        let frame = self
            .wr
            .encode_chunk(data)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.inner.write_all(&frame).await?;
        self.inner.flush().await?;
        Ok(())
    }
}

impl crate::app::PacketWriter for VmessPacketWriter {
    fn write_packet<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(self.write_packet_inner(data))
    }
}

fn parse_vmess_addr(data: &[u8], pos: &mut usize) -> Result<(Address, u16), String> {
    if *pos + 2 > data.len() {
        return Err("truncated vmess address port".to_string());
    }
    let port = u16::from_be_bytes([data[*pos], data[*pos + 1]]);
    *pos += 2;
    if *pos >= data.len() {
        return Err("truncated vmess address type".to_string());
    }
    let atyp = data[*pos];
    *pos += 1;
    let addr = match atyp {
        1 => {
            if *pos + 4 > data.len() {
                return Err("truncated vmess ipv4 address".to_string());
            }
            let ip = Ipv4Addr::new(
                data[*pos],
                data[*pos + 1],
                data[*pos + 2],
                data[*pos + 3],
            );
            *pos += 4;
            Address::Ip(IpAddr::V4(ip))
        }
        2 => {
            if *pos >= data.len() {
                return Err("truncated vmess domain length".to_string());
            }
            let len = data[*pos] as usize;
            *pos += 1;
            if *pos + len > data.len() {
                return Err("truncated vmess domain".to_string());
            }
            let d = String::from_utf8_lossy(&data[*pos..*pos + len]).to_string();
            *pos += len;
            Address::Domain(d)
        }
        3 => {
            if *pos + 16 > data.len() {
                return Err("truncated vmess ipv6 address".to_string());
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&data[*pos..*pos + 16]);
            *pos += 16;
            Address::Ip(IpAddr::V6(Ipv6Addr::from(b)))
        }
        other => return Err(format!("invalid vmess address type {other}")),
    };
    Ok((addr, port))
}

fn write_vmess_addr(out: &mut Vec<u8>, addr: &Address, port: u16) {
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

struct ParsedVmessRequest {
    body_key: [u8; 16],
    body_iv: [u8; 16],
    response_header: u8,
    option: u8,
    security: VmSecurity,
    command: u8,
    target: Destination,
}

fn parse_vmess_request_header(data: &[u8]) -> Result<ParsedVmessRequest, String> {
    if data.len() < 38 + 4 {
        return Err("vmess request header too short".to_string());
    }
    let mut body_key = [0u8; 16];
    let mut body_iv = [0u8; 16];
    body_iv.copy_from_slice(&data[1..17]);
    body_key.copy_from_slice(&data[17..33]);
    let response_header = data[33];
    let option = data[34];
    let sec_pad = data[35];
    let command = data[37];
    let security = parse_security_byte(sec_pad & 0x0f)?;
    let padding_len = (sec_pad >> 4) as usize;
    let mut pos = 38usize;
    let target = match command {
        1 | 2 => {
            let (addr, port) = parse_vmess_addr(data, &mut pos)?;
            Destination::new(addr, port)
        }
        3 => Destination::new(Address::Domain("v1.mux.cool".to_string()), 0),
        4 => return Err("vmess reverse command is not supported".to_string()),
        other => return Err(format!("invalid vmess command {other}")),
    };
    if pos + padding_len + 4 > data.len() {
        return Err("truncated vmess request header padding".to_string());
    }
    pos += padding_len;
    let expected = u32::from_be_bytes([
        data[pos],
        data[pos + 1],
        data[pos + 2],
        data[pos + 3],
    ]);
    let actual = fnv1a32(&data[..pos]);
    if expected != actual {
        return Err("invalid vmess request header checksum".to_string());
    }
    Ok(ParsedVmessRequest {
        body_key,
        body_iv,
        response_header,
        option,
        security,
        command,
        target,
    })
}

fn build_response_header(
    response_header: u8,
    resp_key: &[u8; 16],
    resp_iv: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let plaintext = [response_header, 0u8, 0u8, 0u8];
    let lk = vmess_kdf16(resp_key, &[b"AEAD Resp Header Len Key"]);
    let liv = vmess_kdf(resp_iv, &[b"AEAD Resp Header Len IV"]);
    let pk = vmess_kdf16(resp_key, &[b"AEAD Resp Header Key"]);
    let piv = vmess_kdf(resp_iv, &[b"AEAD Resp Header IV"]);
    let len_len = plaintext.len() as u16;
    let len_cipher = AeadCipher::new(SsCipherKind::Aes128Gcm, &lk)?;
    let len_ct = len_cipher.seal(&nonce12(&liv), &len_len.to_be_bytes())?;
    let hdr_cipher = AeadCipher::new(SsCipherKind::Aes128Gcm, &pk)?;
    let hdr_ct = hdr_cipher.seal(&nonce12(&piv), &plaintext)?;
    let mut out = len_ct;
    out.extend_from_slice(&hdr_ct);
    Ok(out)
}

pub async fn handle_inbound(
    app: Arc<App>,
    tag: &str,
    cfg: &VmessInbound,
    mut stream: BoxedStream,
    peer: SocketAddr,
    local: SocketAddr,
) -> Result<(), String> {
    let hs_timeout = app.policy.user_policy(0).handshake;
    let hs_timeout = if hs_timeout.is_zero() { Duration::from_secs(60) } else { hs_timeout };
    let (user, req) = match tokio::time::timeout(hs_timeout, async {
    let mut auth_id = [0u8; 16];
    stream
        .read_exact(&mut auth_id)
        .await
        .map_err(|e| format!("failed to read vmess auth id: {e}"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let entries = cfg.users.all();
    let mut matched: Option<(crate::users::UserEntry, Vec<u8>)> = None;
    for user in &entries {
        let uuid_bytes = match crate::proto::vless::parse_uuid(&user.id) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let cmd_key = vmess_cmd_key(&uuid_bytes);
        let auth_key = vmess_kdf16(&cmd_key, &[b"AES Auth ID Encryption"]);
        let dec = match aes_ecb_decrypt(&auth_key, &auth_id) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let crc = u32::from_be_bytes([dec[12], dec[13], dec[14], dec[15]]);
        if crc != crc32_ieee(&dec[..12]) {
            continue;
        }
        let t = i64::from_be_bytes([
            dec[0], dec[1], dec[2], dec[3], dec[4], dec[5], dec[6], dec[7],
        ]);
        if t < 0 {
            return Err("vmess timestamp is negative".to_string());
        }
        if (t - now).abs() > 120 {
            return Err("invalid vmess timestamp, perhaps unsynchronized time".to_string());
        }
        {
            let mut replay = cfg.replay.lock().unwrap();
            replay.retain(|_, v| v.elapsed() < Duration::from_secs(120));
            if replay.contains_key(&auth_id) {
                return Err("replayed vmess request".to_string());
            }
            replay.insert(auth_id, Instant::now());
        }
        let mut len_ct = [0u8; 18];
        stream
            .read_exact(&mut len_ct)
            .await
            .map_err(|e| format!("failed to read vmess header length: {e}"))?;
        let mut conn_nonce = [0u8; 8];
        stream
            .read_exact(&mut conn_nonce)
            .await
            .map_err(|e| format!("failed to read vmess connection nonce: {e}"))?;
        let auth_slice: &[u8] = &auth_id;
        let nonce_slice: &[u8] = &conn_nonce;
        let len_key = vmess_kdf16(
            &cmd_key,
            &[
                b"VMess Header AEAD Key_Length",
                auth_slice,
                nonce_slice,
            ],
        );
        let len_iv = vmess_kdf(
            &cmd_key,
            &[
                b"VMess Header AEAD Nonce_Length",
                auth_slice,
                nonce_slice,
            ],
        );
        let len_cipher = AeadCipher::new(SsCipherKind::Aes128Gcm, &len_key)?;
        let len_plain = len_cipher
            .open_aad(&nonce12(&len_iv), &len_ct, auth_slice)
            .map_err(|_| "failed to decrypt vmess header length".to_string())?;
        if len_plain.len() != 2 {
            return Err("invalid vmess header length".to_string());
        }
        let hlen = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
        if hlen == 0 || hlen > 8192 {
            return Err("invalid vmess header size".to_string());
        }
        let mut payload_ct = vec![0u8; hlen + 16];
        stream
            .read_exact(&mut payload_ct)
            .await
            .map_err(|e| format!("failed to read vmess header payload: {e}"))?;
        let payload_key = vmess_kdf16(
            &cmd_key,
            &[b"VMess Header AEAD Key", auth_slice, nonce_slice],
        );
        let payload_iv = vmess_kdf(
            &cmd_key,
            &[b"VMess Header AEAD Nonce", auth_slice, nonce_slice],
        );
        let payload_cipher = AeadCipher::new(SsCipherKind::Aes128Gcm, &payload_key)?;
        let header_data = payload_cipher
            .open_aad(&nonce12(&payload_iv), &payload_ct, auth_slice)
            .map_err(|_| "failed to decrypt vmess header payload".to_string())?;
        matched = Some((user.clone(), header_data));
        break;
    }
    let (user, header_data) =
        matched.ok_or_else(|| "invalid vmess user".to_string())?;
    let req = parse_vmess_request_header(&header_data)?;
    Ok::<_, String>((user, req))
    }).await {
        Ok(r) => r?,
        Err(_) => return Err("vmess request header read timed out".to_string()),
    };

    let mut resp_key = [0u8; 16];
    resp_key.copy_from_slice(&Sha256::digest(req.body_key)[..16]);
    let mut resp_iv = [0u8; 16];
    resp_iv.copy_from_slice(&Sha256::digest(req.body_iv)[..16]);
    let resp_hdr = build_response_header(req.response_header, &resp_key, &resp_iv)?;
    stream
        .write_all(&resp_hdr)
        .await
        .map_err(|e| format!("failed to write vmess response header: {e}"))?;

    let rd_body = BodyCrypto::new(
        req.security,
        req.option,
        &req.body_key,
        &req.body_iv,
        &req.body_key,
        &req.body_iv,
    )?;
    let wr_body = BodyCrypto::new(
        req.security,
        req.option,
        &resp_key,
        &resp_iv,
        &req.body_key,
        &req.body_iv,
    )?;
    match req.command {
        1 => {
            let vm_stream: BoxedStream =
                Box::new(VmessStream::new_server(stream, rd_body, wr_body));
            app.handle_tcp(
                tag,
                "vmess",
                Some(user.email),
                peer,
                local,
                0,
                req.target,
                vm_stream,
                Vec::new(),
            )
            .await;
            Ok(())
        }
        2 => {
            let (r, w) = tokio::io::split(stream);
            let mut reader = VmessPacketReader::new_server(r, rd_body);
            let mut writer = VmessPacketWriter::new_server(w, wr_body);
            app.handle_udp_packets(
                tag,
                "vmess",
                Some(user.email),
                peer,
                local,
                0,
                req.target,
                &mut reader,
                &mut writer,
            )
            .await
        }
        3 => {
            let vm_stream: BoxedStream =
                Box::new(VmessStream::new_server(stream, rd_body, wr_body));
            app.handle_xudp_mux(tag, "vmess", Some(user.email), peer, local, 0, vm_stream, false)
                .await
        }
        other => Err(format!("unsupported vmess command {other}")),
    }
}

pub fn resolve_security(name: &str) -> Result<(VmSecurity, bool), String> {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "" | "auto" => Ok((VmSecurity::AesGcm, false)),
        "aes-128-gcm" | "aes128-gcm" | "aes128_gcm" => Ok((VmSecurity::AesGcm, false)),
        "chacha20-poly1305" | "chacha20" | "chacha20_poly1305" => {
            Ok((VmSecurity::ChaCha, false))
        }
        "none" => Ok((VmSecurity::None, false)),
        "zero" => Ok((VmSecurity::None, true)),
        other => Err(format!("invalid vmess security '{other}'")),
    }
}

pub async fn dial_udp(
    mut stream: BoxedStream,
    cfg: &VmessClientConfig,
    target: &Destination,
) -> Result<(Box<dyn crate::app::PacketReader>, Box<dyn crate::app::PacketWriter>), String> {
    let uuid_bytes = crate::proto::vless::parse_uuid(&cfg.uuid)?;
    let (mut sec, zero) = resolve_security(&cfg.security)?;
    let mut option = 0x01u8;
    if !zero {
        if matches!(sec, VmSecurity::AesGcm | VmSecurity::ChaCha | VmSecurity::None) {
            option |= 0x04;
        }
        if matches!(sec, VmSecurity::AesGcm | VmSecurity::ChaCha) {
            option |= 0x08;
        }
    } else {
        sec = VmSecurity::None;
        option = 0;
    }
    if cfg.experiments.contains("AuthenticatedLength") {
        option |= 0x10;
    }
    let mut body_key = [0u8; 16];
    let mut body_iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut body_key);
    rand::thread_rng().fill_bytes(&mut body_iv);
    let response_header = rand::random::<u8>();
    let padding_len = (rand::random::<u8>() % 16) as usize;
    let sec_code = match sec {
        VmSecurity::AesGcm => 3u8,
        VmSecurity::ChaCha => 4u8,
        VmSecurity::None => 5u8,
    };
    let mut plain = Vec::with_capacity(64);
    plain.push(1u8);
    plain.extend_from_slice(&body_iv);
    plain.extend_from_slice(&body_key);
    plain.push(response_header);
    plain.push(option);
    plain.push(((padding_len as u8) << 4) | sec_code);
    plain.push(0u8);
    plain.push(2u8);
    write_vmess_addr(&mut plain, &target.address, target.port);
    if padding_len > 0 {
        let start = plain.len();
        plain.resize(start + padding_len, 0);
        rand::thread_rng().fill_bytes(&mut plain[start..]);
    }
    let checksum = fnv1a32(&plain);
    plain.extend_from_slice(&checksum.to_be_bytes());
    let cmd_key = vmess_cmd_key(&uuid_bytes);
    let sealed = seal_vmess_aead_header(&cmd_key, &plain)?;
    stream
        .write_all(&sealed)
        .await
        .map_err(|e| format!("failed to write vmess request header: {e}"))?;

    let mut resp_key = [0u8; 16];
    resp_key.copy_from_slice(&Sha256::digest(body_key)[..16]);
    let mut resp_iv = [0u8; 16];
    resp_iv.copy_from_slice(&Sha256::digest(body_iv)[..16]);
    let wr_body = BodyCrypto::new(sec, option, &body_key, &body_iv, &body_key, &body_iv)?;
    let init = ResponseInit::new(
        resp_key,
        resp_iv,
        response_header,
        sec,
        option,
        body_key,
        body_iv,
    )?;
    let (r, w) = tokio::io::split(stream);
    Ok((
        Box::new(VmessPacketReader::new_client(r, init)),
        Box::new(VmessPacketWriter::new_server(w, wr_body)),
    ))
}

async fn dial_command(
    mut stream: BoxedStream,
    cfg: &VmessClientConfig,
    target: Option<&Destination>,
    command: u8,
) -> Result<BoxedStream, String> {
    let uuid_bytes = crate::proto::vless::parse_uuid(&cfg.uuid)?;
    let (mut sec, zero) = resolve_security(&cfg.security)?;
    let mut option = 0x01u8;
    if !zero {
        if matches!(sec, VmSecurity::AesGcm | VmSecurity::ChaCha | VmSecurity::None) {
            option |= 0x04;
        }
        if matches!(sec, VmSecurity::AesGcm | VmSecurity::ChaCha) {
            option |= 0x08;
        }
    } else {
        sec = VmSecurity::None;
        option = 0;
    }
    if cfg.experiments.contains("AuthenticatedLength") {
        option |= 0x10;
    }
    let mut body_key = [0u8; 16];
    let mut body_iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut body_key);
    rand::thread_rng().fill_bytes(&mut body_iv);
    let response_header = rand::random::<u8>();
    let padding_len = (rand::random::<u8>() % 16) as usize;
    let sec_code = match sec {
        VmSecurity::AesGcm => 3u8,
        VmSecurity::ChaCha => 4u8,
        VmSecurity::None => 5u8,
    };
    let mut plain = Vec::with_capacity(64);
    plain.push(1u8);
    plain.extend_from_slice(&body_iv);
    plain.extend_from_slice(&body_key);
    plain.push(response_header);
    plain.push(option);
    plain.push(((padding_len as u8) << 4) | sec_code);
    plain.push(0u8);
    plain.push(command);
    if let Some(target) = target {
        write_vmess_addr(&mut plain, &target.address, target.port);
    }
    if padding_len > 0 {
        let start = plain.len();
        plain.resize(start + padding_len, 0);
        rand::thread_rng().fill_bytes(&mut plain[start..]);
    }
    let checksum = fnv1a32(&plain);
    plain.extend_from_slice(&checksum.to_be_bytes());
    let cmd_key = vmess_cmd_key(&uuid_bytes);
    let sealed = seal_vmess_aead_header(&cmd_key, &plain)?;
    stream
        .write_all(&sealed)
        .await
        .map_err(|e| format!("failed to write vmess request header: {e}"))?;

    let mut resp_key = [0u8; 16];
    resp_key.copy_from_slice(&Sha256::digest(body_key)[..16]);
    let mut resp_iv = [0u8; 16];
    resp_iv.copy_from_slice(&Sha256::digest(body_iv)[..16]);
    let wr_body = BodyCrypto::new(
        sec,
        option,
        &body_key,
        &body_iv,
        &body_key,
        &body_iv,
    )?;
    let init = ResponseInit::new(
        resp_key,
        resp_iv,
        response_header,
        sec,
        option,
        body_key,
        body_iv,
    )?;
    Ok(Box::new(VmessStream::new_client(stream, init, wr_body)))
}

pub async fn dial(
    stream: BoxedStream,
    cfg: &VmessClientConfig,
    target: &Destination,
) -> Result<BoxedStream, String> {
    dial_command(stream, cfg, Some(target), 1).await
}

pub async fn dial_mux(
    stream: BoxedStream,
    cfg: &VmessClientConfig,
) -> Result<BoxedStream, String> {
    dial_command(stream, cfg, None, 3).await
}
