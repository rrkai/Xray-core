use crate::mlkem::{DecapsulationKey768, EncapsulationKey768};
use crate::proto::ss2022::{blake3_derive_key_bytes, blake3_hash_full};
use crate::proxy::BoxedStream;
use crate::x25519;
use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes::Aes256;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::Aes256Gcm;
use base64::Engine;
use chacha20poly1305::ChaCha20Poly1305;
use rand::RngCore;
use std::collections::{HashMap, HashSet};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_NONCE: [u8; 12] = [0xff; 12];

fn rand_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut v);
    v
}

fn rand_between(from: i64, to: i64) -> i64 {
    if from == to {
        return from;
    }
    let (lo, hi) = if from < to { (from, to) } else { (to, from) };
    let span = (hi - lo) as u64;
    if span == 0 {
        return lo;
    }
    let v = rand::RngCore::next_u64(&mut rand::thread_rng());
    lo + (v % span) as i64
}

fn encode_length(v: usize) -> [u8; 2] {
    [((v >> 8) & 0xff) as u8, (v & 0xff) as u8]
}

fn decode_length(b: &[u8]) -> usize {
    ((b[0] as usize) << 8) | (b[1] as usize)
}

fn encode_header(out: &mut [u8; 5], len: usize) {
    out[0] = 23;
    out[1] = 3;
    out[2] = 3;
    out[3] = ((len >> 8) & 0xff) as u8;
    out[4] = (len & 0xff) as u8;
}

fn decode_header(h: &[u8]) -> Result<usize, String> {
    if h.len() < 5 {
        return Err("invalid header: short".to_string());
    }
    let mut l = ((h[3] as usize) << 8) | (h[4] as usize);
    if h[0] != 23 || h[1] != 3 || h[2] != 3 {
        l = 0;
    }
    if !(17..=16640).contains(&l) {
        return Err(format!("invalid header: {:?}", &h[..5]));
    }
    Ok(l)
}

fn parse_padding(padding: &str) -> Result<(Vec<[i64; 3]>, Vec<[i64; 3]>), String> {
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    if padding.is_empty() {
        return Ok((lens, gaps));
    }
    let mut max_len = 0i64;
    for (idx, s) in padding.split('.').enumerate() {
        let x: Vec<&str> = s.split('-').collect();
        if x.len() < 3 || x[0].is_empty() || x[1].is_empty() || x[2].is_empty() {
            return Err(format!("invalid padding lenth/gap parameter: {s}"));
        }
        let y = [
            x[0].parse::<i64>().map_err(|_| format!("invalid padding parameter: {s}"))?,
            x[1].parse::<i64>().map_err(|_| format!("invalid padding parameter: {s}"))?,
            x[2].parse::<i64>().map_err(|_| format!("invalid padding parameter: {s}"))?,
        ];
        if idx == 0 && (y[0] < 100 || y[1] < 18 + 17 || y[2] < 18 + 17) {
            return Err("first padding length must not be smaller than 35".to_string());
        }
        if idx % 2 == 0 {
            lens.push(y);
            max_len += y[1].max(y[2]);
        } else {
            gaps.push(y);
        }
    }
    if max_len > 18 + 65535 {
        return Err("total padding length must not be larger than 65553".to_string());
    }
    Ok((lens, gaps))
}

fn create_padding(
    lens_cfg: &[[i64; 3]],
    gaps_cfg: &[[i64; 3]],
) -> (usize, Vec<i64>, Vec<u64>) {
    let default_lens = [[100i64, 111, 1111], [50, 0, 3333]];
    let default_gaps = [[75i64, 0, 111]];
    let lens_cfg = if lens_cfg.is_empty() { &default_lens[..] } else { lens_cfg };
    let gaps_cfg = if gaps_cfg.is_empty() { &default_gaps[..] } else { gaps_cfg };
    let mut total = 0usize;
    let mut lens = Vec::new();
    for y in lens_cfg {
        let mut l = 0i64;
        if y[0] >= rand_between(0, 100) {
            l = rand_between(y[1], y[2]);
        }
        total += l.max(0) as usize;
        lens.push(l);
    }
    let mut gaps = Vec::new();
    for y in gaps_cfg {
        let mut g = 0i64;
        if y[0] >= rand_between(0, 100) {
            g = rand_between(y[1], y[2]);
        }
        gaps.push(g.max(0) as u64);
    }
    (total, lens, gaps)
}

struct AesCtr {
    cipher: Aes256,
    counter: [u8; 16],
    buf: [u8; 16],
    pos: usize,
}

impl AesCtr {
    fn new(key: &[u8], iv: &[u8]) -> Result<Self, String> {
        if iv.len() != 16 {
            return Err("invalid ctr iv length".to_string());
        }
        let k = blake3_derive_key_bytes(b"VLESS", key, 32)?;
        let cipher = Aes256::new_from_slice(&k).map_err(|_| "invalid aes key".to_string())?;
        let mut counter = [0u8; 16];
        counter.copy_from_slice(iv);
        Ok(Self {
            cipher,
            counter,
            buf: [0u8; 16],
            pos: 16,
        })
    }

    fn inc_counter(&mut self) {
        for i in (0..16).rev() {
            self.counter[i] = self.counter[i].wrapping_add(1);
            if self.counter[i] != 0 {
                break;
            }
        }
    }

    fn xor(&mut self, data: &mut [u8]) {
        let mut idx = 0usize;
        while idx < data.len() {
            if self.pos == 16 {
                let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(&self.counter);
                self.cipher.encrypt_block(&mut block);
                self.buf.copy_from_slice(&block);
                self.inc_counter();
                self.pos = 0;
            }
            let n = (16 - self.pos).min(data.len() - idx);
            for k in 0..n {
                data[idx + k] ^= self.buf[self.pos + k];
            }
            self.pos += n;
            idx += n;
        }
    }
}

enum AeadImpl {
    Aes(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
}

struct VEncAead {
    cipher: AeadImpl,
    nonce: [u8; 12],
}

impl VEncAead {
    fn new(ctx: &[u8], key: &[u8], use_aes: bool) -> Result<Self, String> {
        let k = blake3_derive_key_bytes(ctx, key, 32)?;
        let cipher = if use_aes {
            let c = Aes256Gcm::new_from_slice(&k).map_err(|_| "invalid aead key".to_string())?;
            AeadImpl::Aes(c)
        } else {
            let c = ChaCha20Poly1305::new_from_slice(&k)
                .map_err(|_| "invalid aead key".to_string())?;
            AeadImpl::ChaCha(c)
        };
        Ok(Self {
            cipher,
            nonce: [0u8; 12],
        })
    }

    fn increase_nonce(n: &mut [u8; 12]) {
        for i in (0..12).rev() {
            n[i] = n[i].wrapping_add(1);
            if n[i] != 0 {
                break;
            }
        }
    }

    fn seal_with(&self, nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        let payload = Payload { msg: plaintext, aad };
        match &self.cipher {
            AeadImpl::Aes(c) => c
                .encrypt(aes_gcm::Nonce::from_slice(nonce), payload)
                .map_err(|_| "aead seal failed".to_string()),
            AeadImpl::ChaCha(c) => c
                .encrypt(chacha20poly1305::Nonce::from_slice(nonce), payload)
                .map_err(|_| "aead seal failed".to_string()),
        }
    }

    fn open_with(&self, nonce: &[u8; 12], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        let payload = Payload { msg: ct, aad };
        match &self.cipher {
            AeadImpl::Aes(c) => c
                .decrypt(aes_gcm::Nonce::from_slice(nonce), payload)
                .map_err(|_| "aead open failed".to_string()),
            AeadImpl::ChaCha(c) => c
                .decrypt(chacha20poly1305::Nonce::from_slice(nonce), payload)
                .map_err(|_| "aead open failed".to_string()),
        }
    }

    fn seal_auto(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        Self::increase_nonce(&mut self.nonce);
        let n = self.nonce;
        self.seal_with(&n, plaintext, aad)
    }

    fn open_auto(&mut self, ct: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        Self::increase_nonce(&mut self.nonce);
        let n = self.nonce;
        self.open_with(&n, ct, aad)
    }
}

#[derive(Clone)]
enum ClientKey {
    X25519([u8; 32]),
    MlKem(EncapsulationKey768),
}

impl ClientKey {
    fn index(&self) -> usize {
        match self {
            ClientKey::X25519(_) => 32,
            ClientKey::MlKem(_) => 1088,
        }
    }
}

#[derive(Clone)]
struct ClientCache {
    pfs_key: [u8; 64],
    ticket: [u8; 16],
    expire: Instant,
}

impl std::fmt::Debug for ClientCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientCache")
    }
}

pub struct ClientState {
    pub xor_mode: u8,
    pub seconds: u32,
    keys: Vec<ClientKey>,
    pkey_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    padding_lens: Vec<[i64; 3]>,
    padding_gaps: Vec<[i64; 3]>,
    cache: Mutex<Option<ClientCache>>,
}

impl std::fmt::Debug for ClientState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientState")
            .field("xor_mode", &self.xor_mode)
            .field("seconds", &self.seconds)
            .finish()
    }
}

fn split_prefix_and_keys(
    parts: &[&str],
    allow_key_lens: &[usize],
) -> Result<(String, Vec<Vec<u8>>), String> {
    let mut padding_parts: Vec<String> = Vec::new();
    let mut key_parts: Vec<&str> = Vec::new();
    for p in parts {
        if p.len() < 20 && key_parts.is_empty() {
            padding_parts.push((*p).to_string());
            continue;
        }
        if p.len() < 20 {
            return Err("VLESS encryption: invalid key part".to_string());
        }
        key_parts.push(p);
    }
    let mut keys = Vec::new();
    for kp in key_parts {
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(kp.as_bytes())
            .map_err(|_| "VLESS encryption: invalid base64 key".to_string())?;
        if !allow_key_lens.contains(&b.len()) {
            return Err("VLESS encryption: invalid key length".to_string());
        }
        keys.push(b);
    }
    if keys.is_empty() {
        return Err("VLESS encryption: no keys".to_string());
    }
    Ok((padding_parts.join("."), keys))
}

pub fn parse_client_encryption(s: &str) -> Result<Option<Arc<ClientState>>, String> {
    let s = s.trim();
    if s.is_empty() || s == "none" {
        return Ok(None);
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
        return Err(format!("VLESS encryption: unsupported \"encryption\": {s}"));
    }
    let xor_mode = match parts[1] {
        "native" => 0u8,
        "xorpub" => 1u8,
        "random" => 2u8,
        _ => return Err(format!("VLESS encryption: unsupported mode: {}", parts[1])),
    };
    let seconds = match parts[2] {
        "1rtt" => 0u32,
        "0rtt" => 1u32,
        _ => return Err(format!("VLESS encryption: unsupported epoch: {}", parts[2])),
    };
    let (padding, key_bytes) = split_prefix_and_keys(&parts[3..], &[32, 1184])?;
    let (padding_lens, padding_gaps) = parse_padding(&padding)?;
    let mut keys = Vec::new();
    let mut pkey_bytes = Vec::new();
    let mut hash32s = Vec::new();
    let mut relays_length = 0usize;
    for kb in key_bytes {
        let h = blake3_hash_full(&kb);
        hash32s.push(h);
        if kb.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&kb);
            keys.push(ClientKey::X25519(arr));
            relays_length += 32 + 32;
        } else {
            let ek = EncapsulationKey768::from_bytes(&kb)?;
            keys.push(ClientKey::MlKem(ek));
            relays_length += 1088 + 32;
        }
        pkey_bytes.push(kb);
    }
    relays_length -= 32;
    Ok(Some(Arc::new(ClientState {
        xor_mode,
        seconds,
        keys,
        pkey_bytes,
        hash32s,
        relays_length,
        padding_lens,
        padding_gaps,
        cache: Mutex::new(None),
    })))
}

enum ServerKey {
    X25519 { sk: [u8; 32] },
    MlKem { dk: DecapsulationKey768 },
}

impl ServerKey {
    fn index(&self) -> usize {
        match self {
            ServerKey::X25519 { .. } => 32,
            ServerKey::MlKem { .. } => 1088,
        }
    }
}

struct ServerSession {
    pfs_key: [u8; 64],
    nfs_keys: HashSet<[u8; 32]>,
    expires: Instant,
}

pub struct ServerInstance {
    keys: Vec<ServerKey>,
    pkey_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: u8,
    seconds_from: i64,
    seconds_to: i64,
    padding_lens: Vec<[i64; 3]>,
    padding_gaps: Vec<[i64; 3]>,
    sessions: Mutex<HashMap<[u8; 16], ServerSession>>,
}

pub fn parse_server_decryption(s: &str) -> Result<Option<Arc<ServerInstance>>, String> {
    let s = s.trim();
    if s.is_empty() || s == "none" {
        return Ok(None);
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
        return Err(format!("VLESS settings: unsupported \"decryption\": {s}"));
    }
    let xor_mode = match parts[1] {
        "native" => 0u8,
        "xorpub" => 1u8,
        "random" => 2u8,
        _ => return Err(format!("VLESS settings: unsupported \"decryption\": {s}")),
    };
    let sec_raw = parts[2].trim_end_matches('s');
    let mut sec_parts = sec_raw.splitn(2, '-');
    let seconds_from = sec_parts
        .next()
        .unwrap_or("")
        .parse::<i64>()
        .map_err(|_| format!("VLESS settings: unsupported \"decryption\": {s}"))?;
    let seconds_to = match sec_parts.next() {
        Some(v) => v
            .parse::<i64>()
            .map_err(|_| format!("VLESS settings: unsupported \"decryption\": {s}"))?,
        None => 0,
    };
    let (padding, key_bytes) = split_prefix_and_keys(&parts[3..], &[32, 64])?;
    let (padding_lens, padding_gaps) = parse_padding(&padding)?;
    let mut keys = Vec::new();
    let mut pkey_bytes = Vec::new();
    let mut hash32s = Vec::new();
    let mut relays_length = 0usize;
    for kb in key_bytes {
        if kb.len() == 32 {
            let mut sk = [0u8; 32];
            sk.copy_from_slice(&kb);
            let pk = x25519::public_key(&sk);
            let h = blake3_hash_full(&pk);
            hash32s.push(h);
            pkey_bytes.push(pk.to_vec());
            keys.push(ServerKey::X25519 { sk });
            relays_length += 32 + 32;
        } else {
            let dk = DecapsulationKey768::from_seed(&kb)?;
            let ek_bytes = dk.encapsulation_key().to_bytes();
            let h = blake3_hash_full(&ek_bytes);
            hash32s.push(h);
            pkey_bytes.push(ek_bytes);
            keys.push(ServerKey::MlKem { dk });
            relays_length += 1088 + 32;
        }
    }
    relays_length -= 32;
    Ok(Some(Arc::new(ServerInstance {
        keys,
        pkey_bytes,
        hash32s,
        relays_length,
        xor_mode,
        seconds_from,
        seconds_to,
        padding_lens,
        padding_gaps,
        sessions: Mutex::new(HashMap::new()),
    })))
}

pub struct VEncStream {
    inner: BoxedStream,
    use_aes: bool,
    united_key: Vec<u8>,
    prewrite: Option<Vec<u8>>,
    aead: Option<VEncAead>,
    peer_aead: Option<VEncAead>,
    peer_padding: Option<usize>,
    client_state_0rtt: Option<Arc<ClientState>>,
    xor_active: bool,
    xor_out_ctr: Option<AesCtr>,
    xor_in_ctr: Option<AesCtr>,
    xor_out_skip: usize,
    xor_in_skip: usize,
    xor_out_hdr: Vec<u8>,
    xor_in_hdr: Vec<u8>,
    raw: Vec<u8>,
    raw_pos: usize,
    raw_eof: bool,
    plain: Vec<u8>,
    plain_pos: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
    accepted: Option<usize>,
}

impl VEncStream {
    fn apply_xor_write(&mut self, buf: &mut [u8]) {
        if !self.xor_active {
            return;
        }
        let mut pos = 0usize;
        while pos < buf.len() {
            let rem = buf.len() - pos;
            if rem <= self.xor_out_skip {
                self.xor_out_skip -= rem;
                break;
            }
            pos += self.xor_out_skip;
            self.xor_out_skip = 0;
            let need = 5 - self.xor_out_hdr.len();
            if buf.len() - pos < need {
                self.xor_out_hdr.extend_from_slice(&buf[pos..]);
                if let Some(c) = self.xor_out_ctr.as_mut() {
                    c.xor(&mut buf[pos..]);
                }
                break;
            }
            let mut hdr = self.xor_out_hdr.clone();
            hdr.extend_from_slice(&buf[pos..pos + need]);
            let l = decode_header(&hdr).unwrap_or(0);
            self.xor_out_skip = l;
            self.xor_out_hdr.clear();
            if let Some(c) = self.xor_out_ctr.as_mut() {
                c.xor(&mut buf[pos..pos + need]);
            }
            pos += need;
        }
    }

    fn apply_xor_read(&mut self, buf: &mut [u8]) {
        if !self.xor_active {
            return;
        }
        let mut pos = 0usize;
        while pos < buf.len() {
            let rem = buf.len() - pos;
            if rem <= self.xor_in_skip {
                self.xor_in_skip -= rem;
                break;
            }
            pos += self.xor_in_skip;
            self.xor_in_skip = 0;
            let need = 5 - self.xor_in_hdr.len();
            if buf.len() - pos < need {
                if let Some(c) = self.xor_in_ctr.as_mut() {
                    c.xor(&mut buf[pos..]);
                }
                self.xor_in_hdr.extend_from_slice(&buf[pos..]);
                break;
            }
            if let Some(c) = self.xor_in_ctr.as_mut() {
                c.xor(&mut buf[pos..pos + need]);
            }
            let mut hdr = self.xor_in_hdr.clone();
            hdr.extend_from_slice(&buf[pos..pos + need]);
            let l = decode_header(&hdr).unwrap_or(0);
            self.xor_in_skip = l;
            self.xor_in_hdr.clear();
            pos += need;
        }
    }

    fn take_raw(&mut self, n: usize) -> Vec<u8> {
        let avail = self.raw.len() - self.raw_pos;
        if avail < n {
            return Vec::new();
        }
        let out = self.raw[self.raw_pos..self.raw_pos + n].to_vec();
        self.raw_pos += n;
        if self.raw_pos == self.raw.len() {
            self.raw.clear();
            self.raw_pos = 0;
        } else if self.raw_pos > 65536 {
            self.raw.drain(..self.raw_pos);
            self.raw_pos = 0;
        }
        out
    }

    fn ensure_raw(&mut self, cx: &mut Context<'_>, need: usize) -> Poll<io::Result<()>> {
        loop {
            let avail = self.raw.len() - self.raw_pos;
            if avail >= need {
                return Poll::Ready(Ok(()));
            }
            let want = need - avail;
            let mut tmp = vec![0u8; want];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        self.raw_eof = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected eof",
                        )));
                    }
                    let mut got = tmp[..n].to_vec();
                    self.apply_xor_read(&mut got);
                    self.raw.extend_from_slice(&got);
                }
            }
        }
    }

    fn expire_0rtt_cache(&self) {
        if let Some(st) = &self.client_state_0rtt {
            if let Ok(mut guard) = st.cache.lock() {
                if let Some(c) = guard.as_ref() {
                    if self.united_key.len() >= 64 && c.pfs_key[..] == self.united_key[..64] {
                        *guard = None;
                    }
                }
            }
        }
    }

    fn drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out_buf[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    self.out_pos += n;
                }
            }
        }
        self.out_buf.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for VEncStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_pos < this.plain.len() {
                let avail = this.plain.len() - this.plain_pos;
                let n = avail.min(buf.remaining());
                buf.put_slice(&this.plain[this.plain_pos..this.plain_pos + n]);
                this.plain_pos += n;
                if this.plain_pos == this.plain.len() {
                    this.plain.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }

            if this.peer_aead.is_none() {
                match this.ensure_raw(cx, 16) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        if e.kind() == io::ErrorKind::UnexpectedEof
                            && this.raw.len() == this.raw_pos
                        {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(())) => {}
                }
                let server_random = this.take_raw(16);
                let mut ctx = [0u8; 16];
                ctx.copy_from_slice(&server_random);
                match VEncAead::new(&ctx, &this.united_key, this.use_aes) {
                    Ok(a) => this.peer_aead = Some(a),
                    Err(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e))),
                }
                if this.xor_active {
                    match AesCtr::new(&this.united_key, &ctx) {
                        Ok(c) => this.xor_in_ctr = Some(c),
                        Err(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e))),
                    }
                }
                continue;
            }

            if let Some(pad_len) = this.peer_padding {
                match this.ensure_raw(cx, pad_len) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        if e.kind() == io::ErrorKind::UnexpectedEof
                            && this.raw.len() == this.raw_pos
                        {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(())) => {}
                }
                let pad = this.take_raw(pad_len);
                this.peer_padding = None;
                let res = this.peer_aead.as_mut().unwrap().open_auto(&pad, &[]);
                if let Err(e) = res {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
                }
                continue;
            }

            match this.ensure_raw(cx, 5) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    if e.kind() == io::ErrorKind::UnexpectedEof && this.raw.len() == this.raw_pos {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {}
            }
            let header = this.raw[this.raw_pos..this.raw_pos + 5].to_vec();
            let l = match decode_header(&header) {
                Ok(l) => l,
                Err(e) => {
                    let _ = this.take_raw(5);
                    if this.client_state_0rtt.is_some() {
                        this.expire_0rtt_cache();
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "new handshake needed",
                        )));
                    }
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
                }
            };
            match this.ensure_raw(cx, 5 + l) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    if e.kind() == io::ErrorKind::UnexpectedEof && this.raw.len() == this.raw_pos {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {}
            }
            let _ = this.take_raw(5);
            let ct = this.take_raw(l);
            let max_nonce = this.peer_aead.as_ref().unwrap().nonce == MAX_NONCE;
            let new_ctx = if max_nonce {
                let mut v = Vec::with_capacity(5 + l);
                v.extend_from_slice(&header);
                v.extend_from_slice(&ct);
                Some(v)
            } else {
                None
            };
            let aad = header.clone();
            let opened = this.peer_aead.as_mut().unwrap().open_auto(&ct, &aad);
            let pt = match opened {
                Ok(p) => p,
                Err(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e))),
            };
            if let Some(c) = new_ctx {
                match VEncAead::new(&c, &this.united_key, this.use_aes) {
                    Ok(a) => this.peer_aead = Some(a),
                    Err(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e))),
                }
            }
            this.plain = pt;
            this.plain_pos = 0;
        }
    }
}

impl AsyncWrite for VEncStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            if this.out_pos < this.out_buf.len() {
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
            if let Some(n) = this.accepted.take() {
                return Poll::Ready(Ok(n));
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let chunk = buf.len().min(8192);
            let mut header = [0u8; 5];
            encode_header(&mut header, chunk + 16);
            let max_nonce = this.aead.as_ref().unwrap().nonce == MAX_NONCE;
            let ct = match this.aead.as_mut().unwrap().seal_auto(&buf[..chunk], &header) {
                Ok(c) => c,
                Err(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e))),
            };
            let mut rec = Vec::with_capacity(5 + ct.len());
            rec.extend_from_slice(&header);
            rec.extend_from_slice(&ct);
            if max_nonce {
                match VEncAead::new(&rec, &this.united_key, this.use_aes) {
                    Ok(a) => this.aead = Some(a),
                    Err(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e))),
                }
            }
            if let Some(pre) = this.prewrite.take() {
                let mut combined = pre;
                combined.extend_from_slice(&rec);
                rec = combined;
            }
            this.apply_xor_write(&mut rec);
            this.out_buf = rec;
            this.out_pos = 0;
            this.accepted = Some(chunk);
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.out_pos < this.out_buf.len() {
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
        if this.out_pos < this.out_buf.len() {
            match this.drain_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub async fn server_handshake(
    mut stream: BoxedStream,
    instance: Arc<ServerInstance>,
) -> Result<BoxedStream, String> {
    let mut iv_and_relays = vec![0u8; 16 + instance.relays_length];
    stream
        .read_exact(&mut iv_and_relays)
        .await
        .map_err(|e| format!("vless encryption read iv/relays: {e}"))?;
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_and_relays[..16]);
    let mut relays = iv_and_relays[16..].to_vec();
    let mut off = 0usize;
    let mut last_ctr: Option<AesCtr> = None;
    let mut nfs_key = Vec::new();
    for j in 0..instance.keys.len() {
        if let Some(ctr) = last_ctr.as_mut() {
            ctr.xor(&mut relays[off..off + 32]);
        }
        let index = instance.keys[j].index();
        if instance.xor_mode > 0 {
            let mut c = AesCtr::new(&instance.pkey_bytes[j], &iv)?;
            c.xor(&mut relays[off..off + index]);
        }
        let key = match &instance.keys[j] {
            ServerKey::X25519 { sk } => {
                let mut peer = [0u8; 32];
                peer.copy_from_slice(&relays[off..off + 32]);
                if peer[31] > 127 {
                    return Err(
                        "the highest bit of the last byte of the peer-sent X25519 public key is not 0"
                            .to_string(),
                    );
                }
                let shared = x25519::shared_secret(sk, &peer);
                if shared.iter().all(|&b| b == 0) {
                    return Err("invalid x25519 shared secret".to_string());
                }
                shared.to_vec()
            }
            ServerKey::MlKem { dk } => dk.decapsulate(&relays[off..off + 1088])?.to_vec(),
        };
        nfs_key = key;
        if j == instance.keys.len() - 1 {
            break;
        }
        off += index;
        let mut c = AesCtr::new(&nfs_key, &iv)?;
        c.xor(&mut relays[off..off + 32]);
        if relays[off..off + 32] != instance.hash32s[j + 1] {
            return Err("unexpected hash32".to_string());
        }
        off += 32;
        last_ctr = Some(c);
    }

    let mut use_aes = true;
    let mut nfs_aead = VEncAead::new(&iv, &nfs_key, use_aes)?;
    let mut encrypted_len = vec![0u8; 18];
    stream
        .read_exact(&mut encrypted_len)
        .await
        .map_err(|e| format!("vless encryption read length: {e}"))?;
    let decrypted_len = match nfs_aead.open_auto(&encrypted_len, &[]) {
        Ok(v) => v,
        Err(_) => {
            use_aes = false;
            nfs_aead = VEncAead::new(&iv, &nfs_key, use_aes)?;
            nfs_aead
                .open_auto(&encrypted_len, &[])
                .map_err(|_| "vless encryption failed to decrypt length".to_string())?
        }
    };
    if decrypted_len.len() < 2 {
        return Err("vless encryption length too short".to_string());
    }
    let length = decode_length(&decrypted_len[..2]);

    if length == 32 {
        if instance.seconds_from == 0 && instance.seconds_to == 0 {
            return Err("0-RTT is not allowed".to_string());
        }
        let mut encrypted_ticket = vec![0u8; 32];
        stream
            .read_exact(&mut encrypted_ticket)
            .await
            .map_err(|e| format!("vless encryption read ticket: {e}"))?;
        let ticket_plain = nfs_aead
            .open_auto(&encrypted_ticket, &[])
            .map_err(|_| "vless encryption failed to decrypt ticket".to_string())?;
        if ticket_plain.len() < 16 {
            return Err("vless encryption invalid ticket".to_string());
        }
        let mut ticket16 = [0u8; 16];
        ticket16.copy_from_slice(&ticket_plain[..16]);
        let mut nfs_arr = [0u8; 32];
        if nfs_key.len() == 32 {
            nfs_arr.copy_from_slice(&nfs_key);
        }
        let pfs_key_opt = {
            let mut map = instance.sessions.lock().unwrap();
            let mut found = None;
            let expired = match map.get(&ticket16) {
                Some(s) => s.expires <= Instant::now(),
                None => false,
            };
            if expired {
                map.remove(&ticket16);
            } else if let Some(s) = map.get_mut(&ticket16) {
                if !s.nfs_keys.insert(nfs_arr) {
                    return Err("replay detected".to_string());
                }
                found = Some(s.pfs_key);
            }
            found
        };
        let Some(pfs_key) = pfs_key_opt else {
            let mut noises = vec![0u8; rand_between(1279, 2279) as usize];
            loop {
                rand::thread_rng().fill_bytes(&mut noises);
                if decode_header(&noises).is_err() {
                    break;
                }
            }
            let _ = stream.write_all(&noises).await;
            return Err("expired ticket".to_string());
        };
        let mut united_key = pfs_key.to_vec();
        united_key.extend_from_slice(&nfs_key);
        let prewrite = rand_bytes(16);
        let aead = VEncAead::new(&prewrite, &united_key, use_aes)?;
        let peer_aead = VEncAead::new(&encrypted_ticket, &united_key, use_aes)?;
        let mut st = VEncStream {
            inner: stream,
            use_aes,
            united_key: united_key.clone(),
            prewrite: Some(prewrite.clone()),
            aead: Some(aead),
            peer_aead: Some(peer_aead),
            peer_padding: None,
            client_state_0rtt: None,
            xor_active: instance.xor_mode == 2,
            xor_out_ctr: None,
            xor_in_ctr: None,
            xor_out_skip: 0,
            xor_in_skip: 0,
            xor_out_hdr: Vec::new(),
            xor_in_hdr: Vec::new(),
            raw: Vec::new(),
            raw_pos: 0,
            raw_eof: false,
            plain: Vec::new(),
            plain_pos: 0,
            out_buf: Vec::new(),
            out_pos: 0,
            accepted: None,
        };
        if instance.xor_mode == 2 {
            st.xor_out_ctr = Some(AesCtr::new(&united_key, &prewrite)?);
            st.xor_in_ctr = Some(AesCtr::new(&united_key, &iv)?);
            st.xor_out_skip = 16;
            st.xor_in_skip = 0;
        }
        return Ok(Box::new(st));
    }

    if length < 1184 + 32 + 16 {
        return Err("too short length".to_string());
    }
    let mut encrypted_pfs = vec![0u8; length];
    stream
        .read_exact(&mut encrypted_pfs)
        .await
        .map_err(|e| format!("vless encryption read pfs key: {e}"))?;
    let pfs_plain = nfs_aead
        .open_auto(&encrypted_pfs, &[])
        .map_err(|_| "vless encryption failed to decrypt pfs key".to_string())?;
    if pfs_plain.len() < 1216 {
        return Err("invalid pfs key length".to_string());
    }
    let ek = EncapsulationKey768::from_bytes(&pfs_plain[..1184])?;
    let (mlkem_key, mlkem_ct) = ek.encapsulate();
    let mut peer_x = [0u8; 32];
    peer_x.copy_from_slice(&pfs_plain[1184..1216]);
    let server_x_sk = x25519::random_private();
    let server_x_pk = x25519::public_key(&server_x_sk);
    let x_key = x25519::shared_secret(&server_x_sk, &peer_x);
    if x_key.iter().all(|&b| b == 0) {
        return Err("invalid x25519 shared secret".to_string());
    }
    let mut pfs_key = [0u8; 64];
    pfs_key[..32].copy_from_slice(&mlkem_key);
    pfs_key[32..].copy_from_slice(&x_key);
    let mut pfs_public_key = Vec::with_capacity(1120);
    pfs_public_key.extend_from_slice(&mlkem_ct);
    pfs_public_key.extend_from_slice(&server_x_pk);
    let mut united_key = pfs_key.to_vec();
    united_key.extend_from_slice(&nfs_key);
    let mut aead = VEncAead::new(&pfs_public_key, &united_key, use_aes)?;
    let mut peer_aead = VEncAead::new(&pfs_plain[..1216], &united_key, use_aes)?;
    let _ = &mut peer_aead;
    let mut ticket = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut ticket);
    let seconds: i64 = if instance.seconds_to == 0 {
        instance.seconds_from * rand_between(50, 100) / 100
    } else {
        rand_between(instance.seconds_from, instance.seconds_to)
    };
    let sec16 = encode_length(seconds.max(0) as usize);
    ticket[0] = sec16[0];
    ticket[1] = sec16[1];
    if seconds > 0 {
        let max_sec = instance.seconds_from.max(instance.seconds_to).max(seconds).max(0) as u64;
        let mut map = instance.sessions.lock().unwrap();
        if map.len() > 1024 {
            let now = Instant::now();
            map.retain(|_, s| s.expires > now);
        }
        map.insert(
            ticket,
            ServerSession {
                pfs_key,
                nfs_keys: HashSet::new(),
                expires: Instant::now() + Duration::from_secs(max_sec + 120),
            },
        );
    }

    let (padding_len, mut padding_lens, padding_gaps) =
        create_padding(&instance.padding_lens, &instance.padding_gaps);
    let pfs_exchange_ct = nfs_aead.seal_with(&MAX_NONCE, &pfs_public_key, &[])?;
    if pfs_exchange_ct.len() != 1136 {
        return Err("internal pfs exchange length error".to_string());
    }
    let ticket_ct = aead.seal_auto(&ticket, &[])?;
    if ticket_ct.len() != 32 {
        return Err("internal ticket length error".to_string());
    }
    let pad_header_ct = aead.seal_auto(&encode_length(padding_len.saturating_sub(18)), &[])?;
    let pad_plain_len = padding_len.saturating_sub(34);
    let pad_data_ct = aead.seal_auto(&vec![0u8; pad_plain_len], &[])?;
    let mut server_hello = Vec::with_capacity(1136 + 32 + padding_len);
    server_hello.extend_from_slice(&pfs_exchange_ct);
    server_hello.extend_from_slice(&ticket_ct);
    server_hello.extend_from_slice(&pad_header_ct);
    server_hello.extend_from_slice(&pad_data_ct);
    if server_hello.len() != 1136 + 32 + padding_len {
        return Err("internal server hello length error".to_string());
    }
    if !padding_lens.is_empty() {
        padding_lens[0] = 1136 + 32 + padding_lens[0].max(0);
    }
    let mut hello_slice: &[u8] = &server_hello;
    for (i, l) in padding_lens.iter().enumerate() {
        let l = (*l).max(0) as usize;
        if l > 0 {
            let n = l.min(hello_slice.len());
            stream
                .write_all(&hello_slice[..n])
                .await
                .map_err(|e| format!("vless encryption write server hello: {e}"))?;
            hello_slice = &hello_slice[n..];
        }
        if let Some(g) = padding_gaps.get(i) {
            if *g > 0 {
                tokio::time::sleep(Duration::from_millis(*g)).await;
            }
        }
    }

    let mut client_pad_hdr = vec![0u8; 18];
    stream
        .read_exact(&mut client_pad_hdr)
        .await
        .map_err(|e| format!("vless encryption read client padding header: {e}"))?;
    let pad_hdr_plain = nfs_aead
        .open_auto(&client_pad_hdr, &[])
        .map_err(|_| "vless encryption failed to decrypt client padding header".to_string())?;
    if pad_hdr_plain.len() < 2 {
        return Err("vless encryption invalid client padding header".to_string());
    }
    let client_pad_len = decode_length(&pad_hdr_plain[..2]);
    let mut client_pad = vec![0u8; client_pad_len];
    stream
        .read_exact(&mut client_pad)
        .await
        .map_err(|e| format!("vless encryption read client padding: {e}"))?;
    nfs_aead
        .open_auto(&client_pad, &[])
        .map_err(|_| "vless encryption failed to decrypt client padding".to_string())?;

    let mut st = VEncStream {
        inner: stream,
        use_aes,
        united_key: united_key.clone(),
        prewrite: None,
        aead: Some(aead),
        peer_aead: Some(peer_aead),
        peer_padding: None,
        client_state_0rtt: None,
        xor_active: instance.xor_mode == 2,
        xor_out_ctr: None,
        xor_in_ctr: None,
        xor_out_skip: 0,
        xor_in_skip: 0,
        xor_out_hdr: Vec::new(),
        xor_in_hdr: Vec::new(),
        raw: Vec::new(),
        raw_pos: 0,
        raw_eof: false,
        plain: Vec::new(),
        plain_pos: 0,
        out_buf: Vec::new(),
        out_pos: 0,
        accepted: None,
    };
    if instance.xor_mode == 2 {
        st.xor_out_ctr = Some(AesCtr::new(&united_key, &ticket)?);
        st.xor_in_ctr = Some(AesCtr::new(&united_key, &iv)?);
    }
    Ok(Box::new(st))
}

pub async fn client_handshake(
    mut stream: BoxedStream,
    state: Arc<ClientState>,
) -> Result<BoxedStream, String> {
    let relays_length = state.relays_length;
    let iv_and_relays_len = 16 + relays_length;
    let pfs_exchange_len = 18 + 1184 + 32 + 16;
    let (mut padding_len, mut padding_lens, padding_gaps) =
        create_padding(&state.padding_lens, &state.padding_gaps);
    let mut client_hello = vec![0u8; iv_and_relays_len + pfs_exchange_len + padding_len];
    let mut iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut iv);
    client_hello[..16].copy_from_slice(&iv);
    let mut nfs_key = Vec::new();
    let mut last_ctr: Option<AesCtr> = None;
    let mut off = 0usize;
    for j in 0..state.keys.len() {
        let index = state.keys[j].index();
        let key_res: Result<Vec<u8>, String> = match &state.keys[j] {
            ClientKey::X25519(peer_pub) => {
                let eph_sk = x25519::random_private();
                let eph_pub = x25519::public_key(&eph_sk);
                client_hello[16 + off..16 + off + 32].copy_from_slice(&eph_pub);
                let shared = x25519::shared_secret(&eph_sk, peer_pub);
                if shared.iter().all(|&b| b == 0) {
                    Err("invalid x25519 shared secret".to_string())
                } else {
                    Ok(shared.to_vec())
                }
            }
            ClientKey::MlKem(ek) => {
                let (shared, ct) = ek.encapsulate();
                client_hello[16 + off..16 + off + 1088].copy_from_slice(&ct);
                Ok(shared.to_vec())
            }
        };
        nfs_key = key_res?;
        if state.xor_mode > 0 {
            let mut c = AesCtr::new(&state.pkey_bytes[j], &iv)?;
            c.xor(&mut client_hello[16 + off..16 + off + index]);
        }
        if let Some(ctr) = last_ctr.as_mut() {
            ctr.xor(&mut client_hello[16 + off..16 + off + 32]);
        }
        if j == state.keys.len() - 1 {
            break;
        }
        {
            let dst = &mut client_hello[16 + off + index..16 + off + index + 32];
            dst.copy_from_slice(&state.hash32s[j + 1]);
            let mut c = AesCtr::new(&nfs_key, &iv)?;
            c.xor(dst);
            last_ctr = Some(c);
        }
        off += index + 32;
    }

    let mut nfs_aead = VEncAead::new(&iv, &nfs_key, true)?;
    let cache_snapshot = if state.seconds > 0 {
        state.cache.lock().unwrap().clone()
    } else {
        None
    };
    if let Some(c) = cache_snapshot {
        if c.expire > Instant::now() {
            let mut united = c.pfs_key.to_vec();
            united.extend_from_slice(&nfs_key);
            let enc_len = nfs_aead.seal_auto(&encode_length(32), &[])?;
            let enc_ticket = nfs_aead.seal_auto(&c.ticket, &[])?;
            let mut prewrite = Vec::with_capacity(iv_and_relays_len + 18 + 32);
            prewrite.extend_from_slice(&client_hello[..iv_and_relays_len]);
            prewrite.extend_from_slice(&enc_len);
            prewrite.extend_from_slice(&enc_ticket);
            let aead = VEncAead::new(&enc_ticket, &united, true)?;
            let (out_ctr, in_ctr, out_skip, in_skip) = if state.xor_mode == 2 {
                (
                    Some(AesCtr::new(&united, &iv)?),
                    None,
                    prewrite.len(),
                    16usize,
                )
            } else {
                (None, None, 0, 0)
            };
            let st = VEncStream {
                inner: stream,
                use_aes: true,
                united_key: united,
                prewrite: Some(prewrite),
                aead: Some(aead),
                peer_aead: None,
                peer_padding: None,
                client_state_0rtt: Some(state.clone()),
                xor_active: state.xor_mode == 2,
                xor_out_ctr: out_ctr,
                xor_in_ctr: in_ctr,
                xor_out_skip: out_skip,
                xor_in_skip: in_skip,
                xor_out_hdr: Vec::new(),
                xor_in_hdr: Vec::new(),
                raw: Vec::new(),
                raw_pos: 0,
                raw_eof: false,
                plain: Vec::new(),
                plain_pos: 0,
                out_buf: Vec::new(),
                out_pos: 0,
                accepted: None,
            };
            return Ok(Box::new(st));
        }
    }

    let enc_len_hdr = nfs_aead.seal_auto(&encode_length(pfs_exchange_len - 18), &[])?;
    let mlkem_dk = DecapsulationKey768::generate();
    let x_sk = x25519::random_private();
    let x_pk = x25519::public_key(&x_sk);
    let mut pfs_pub = Vec::with_capacity(1216);
    pfs_pub.extend_from_slice(&mlkem_dk.encapsulation_key().to_bytes());
    pfs_pub.extend_from_slice(&x_pk);
    let body_ct = nfs_aead.seal_auto(&pfs_pub, &[])?;
    if enc_len_hdr.len() != 18 || body_ct.len() != pfs_exchange_len - 18 {
        return Err("internal pfs exchange length error".to_string());
    }
    client_hello[iv_and_relays_len..iv_and_relays_len + 18].copy_from_slice(&enc_len_hdr);
    client_hello[iv_and_relays_len + 18..iv_and_relays_len + pfs_exchange_len]
        .copy_from_slice(&body_ct);
    let pad_header_ct = nfs_aead.seal_auto(&encode_length(padding_len.saturating_sub(18)), &[])?;
    let zeros = vec![0u8; padding_len.saturating_sub(34)];
    let pad_data_ct = nfs_aead.seal_auto(&zeros, &[])?;
    let pad_off = iv_and_relays_len + pfs_exchange_len;
    if pad_header_ct.len() != 18
        || pad_header_ct.len() + pad_data_ct.len() != padding_len
        || pad_off + padding_len != client_hello.len()
    {
        return Err("internal client padding length error".to_string());
    }
    client_hello[pad_off..pad_off + 18].copy_from_slice(&pad_header_ct);
    client_hello[pad_off + 18..].copy_from_slice(&pad_data_ct);
    let _ = &mut padding_len;

    if !padding_lens.is_empty() {
        padding_lens[0] = iv_and_relays_len as i64 + pfs_exchange_len as i64 + padding_lens[0].max(0);
    }
    let mut hello_slice: &[u8] = &client_hello;
    for (i, l) in padding_lens.iter().enumerate() {
        let l = (*l).max(0) as usize;
        if l > 0 {
            let n = l.min(hello_slice.len());
            stream
                .write_all(&hello_slice[..n])
                .await
                .map_err(|e| format!("vless encryption write client hello: {e}"))?;
            hello_slice = &hello_slice[n..];
        }
        if let Some(g) = padding_gaps.get(i) {
            if *g > 0 {
                tokio::time::sleep(Duration::from_millis(*g)).await;
            }
        }
    }

    let mut encrypted_pfs = vec![0u8; 1136];
    stream
        .read_exact(&mut encrypted_pfs)
        .await
        .map_err(|e| format!("vless encryption read server pfs key: {e}"))?;
    let pfs_pub_server = nfs_aead
        .open_with(&MAX_NONCE, &encrypted_pfs, &[])
        .map_err(|_| "vless encryption failed to decrypt server pfs key".to_string())?;
    if pfs_pub_server.len() < 1120 {
        return Err("invalid server pfs key".to_string());
    }
    let mlkem_key = mlkem_dk.decapsulate(&pfs_pub_server[..1088])?;
    let mut srv_x = [0u8; 32];
    srv_x.copy_from_slice(&pfs_pub_server[1088..1120]);
    let x_key = x25519::shared_secret(&x_sk, &srv_x);
    if x_key.iter().all(|&b| b == 0) {
        return Err("invalid x25519 shared secret".to_string());
    }
    let mut pfs_key = [0u8; 64];
    pfs_key[..32].copy_from_slice(&mlkem_key);
    pfs_key[32..].copy_from_slice(&x_key);
    let mut united = pfs_key.to_vec();
    united.extend_from_slice(&nfs_key);
    let aead = VEncAead::new(&pfs_pub, &united, true)?;
    let mut peer_aead = VEncAead::new(&pfs_pub_server[..1120], &united, true)?;

    let mut encrypted_ticket = vec![0u8; 32];
    stream
        .read_exact(&mut encrypted_ticket)
        .await
        .map_err(|e| format!("vless encryption read ticket: {e}"))?;
    let ticket_plain = peer_aead
        .open_auto(&encrypted_ticket, &[])
        .map_err(|_| "vless encryption failed to decrypt ticket".to_string())?;
    if ticket_plain.len() < 16 {
        return Err("vless encryption invalid ticket".to_string());
    }
    let seconds = decode_length(&ticket_plain[..2]);
    let mut ticket16 = [0u8; 16];
    ticket16.copy_from_slice(&ticket_plain[..16]);
    if state.seconds > 0 && seconds > 0 {
        let mut guard = state.cache.lock().unwrap();
        *guard = Some(ClientCache {
            pfs_key,
            ticket: ticket16,
            expire: Instant::now() + Duration::from_secs(seconds as u64),
        });
    }

    let mut encrypted_len = vec![0u8; 18];
    stream
        .read_exact(&mut encrypted_len)
        .await
        .map_err(|e| format!("vless encryption read server padding header: {e}"))?;
    let len_plain = peer_aead
        .open_auto(&encrypted_len, &[])
        .map_err(|_| "vless encryption failed to decrypt server padding header".to_string())?;
    if len_plain.len() < 2 {
        return Err("vless encryption invalid server padding header".to_string());
    }
    let peer_padding_len = decode_length(&len_plain[..2]);
    let (out_ctr, in_ctr, out_skip, in_skip) = if state.xor_mode == 2 {
        (
            Some(AesCtr::new(&united, &iv)?),
            Some(AesCtr::new(&united, &ticket16)?),
            0,
            peer_padding_len,
        )
    } else {
        (None, None, 0, 0)
    };
    let st = VEncStream {
        inner: stream,
        use_aes: true,
        united_key: united,
        prewrite: None,
        aead: Some(aead),
        peer_aead: Some(peer_aead),
        peer_padding: Some(peer_padding_len),
        client_state_0rtt: None,
        xor_active: state.xor_mode == 2,
        xor_out_ctr: out_ctr,
        xor_in_ctr: in_ctr,
        xor_out_skip: out_skip,
        xor_in_skip: in_skip,
        xor_out_hdr: Vec::new(),
        xor_in_hdr: Vec::new(),
        raw: Vec::new(),
        raw_pos: 0,
        raw_eof: false,
        plain: Vec::new(),
        plain_pos: 0,
        out_buf: Vec::new(),
        out_pos: 0,
        accepted: None,
    };
    Ok(Box::new(st))
}
