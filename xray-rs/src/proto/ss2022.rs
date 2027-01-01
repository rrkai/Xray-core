use crate::crypto::{increment_nonce, AeadCipher, SsCipherKind};
use crate::net::Destination;
use crate::proto::shadowsocks::{read_ss_addr_from_slice, write_ss_addr};
use crate::proxy::BoxedStream;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as AesKeyInit};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const B3_CHUNK_START: u32 = 1;
const B3_CHUNK_END: u32 = 2;
const B3_PARENT: u32 = 4;
const B3_ROOT: u32 = 8;
const B3_DERIVE_KEY_CONTEXT: u32 = 32;
const B3_DERIVE_KEY_MATERIAL: u32 = 64;

const B3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const B3_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline]
fn b3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn b3_compress(cv: &[u32; 8], block: &[u8; 64], block_len: u32, flags: u32) -> [u32; 16] {
    b3_compress_ctr(cv, block, block_len, 0, flags)
}

fn b3_compress_ctr(
    cv: &[u32; 8],
    block: &[u8; 64],
    block_len: u32,
    counter: u64,
    flags: u32,
) -> [u32; 16] {
    let mut m = [0u32; 16];
    for i in 0..16 {
        m[i] = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    let mut state = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    for _round in 0..7 {
        b3_g(&mut state, 0, 4, 8, 12, m[0], m[1]);
        b3_g(&mut state, 1, 5, 9, 13, m[2], m[3]);
        b3_g(&mut state, 2, 6, 10, 14, m[4], m[5]);
        b3_g(&mut state, 3, 7, 11, 15, m[6], m[7]);
        b3_g(&mut state, 0, 5, 10, 15, m[8], m[9]);
        b3_g(&mut state, 1, 6, 11, 12, m[10], m[11]);
        b3_g(&mut state, 2, 7, 8, 13, m[12], m[13]);
        b3_g(&mut state, 3, 4, 9, 14, m[14], m[15]);
        let old = m;
        for i in 0..16 {
            m[i] = old[B3_PERM[i]];
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn b3_hash_small(input: &[u8], key: &[u32; 8], flags_base: u32) -> Result<[u32; 8], String> {
    if input.len() > 64 {
        return Err("blake3 input exceeds single block".to_string());
    }
    let mut block = [0u8; 64];
    block[..input.len()].copy_from_slice(input);
    let flags = flags_base | B3_CHUNK_START | B3_CHUNK_END | B3_ROOT;
    let out = b3_compress(key, &block, input.len() as u32, flags);
    let mut words = [0u32; 8];
    words.copy_from_slice(&out[..8]);
    Ok(words)
}

fn b3_subtree(
    input: &[u8],
    chunk_counter: u64,
    key: &[u32; 8],
    flags_base: u32,
    is_root: bool,
) -> [u32; 8] {
    if input.len() <= 1024 {
        let mut cv = *key;
        let block_count = if input.is_empty() {
            1
        } else {
            (input.len() + 63) / 64
        };
        for bi in 0..block_count {
            let start = bi * 64;
            let end = (start + 64).min(input.len());
            let mut block = [0u8; 64];
            if start < input.len() {
                block[..end - start].copy_from_slice(&input[start..end]);
            }
            let mut flags = flags_base;
            if bi == 0 {
                flags |= B3_CHUNK_START;
            }
            if bi + 1 == block_count {
                flags |= B3_CHUNK_END;
                if is_root {
                    flags |= B3_ROOT;
                }
            }
            let out = b3_compress_ctr(
                &cv,
                &block,
                (end - start) as u32,
                chunk_counter,
                flags,
            );
            let mut words = [0u32; 8];
            words.copy_from_slice(&out[..8]);
            if bi + 1 == block_count {
                return words;
            }
            cv = words;
        }
        return cv;
    }
    let total_chunks = (input.len() + 1023) / 1024;
    let mut left_chunks = 1usize;
    while left_chunks * 2 < total_chunks {
        left_chunks *= 2;
    }
    let left_len = left_chunks * 1024;
    let left_cv = b3_subtree(
        &input[..left_len],
        chunk_counter,
        key,
        flags_base,
        false,
    );
    let right_cv = b3_subtree(
        &input[left_len..],
        chunk_counter + left_chunks as u64,
        key,
        flags_base,
        false,
    );
    let mut block = [0u8; 64];
    for i in 0..8 {
        block[i * 4..i * 4 + 4].copy_from_slice(&left_cv[i].to_le_bytes());
        block[32 + i * 4..32 + i * 4 + 4].copy_from_slice(&right_cv[i].to_le_bytes());
    }
    let flags = flags_base | B3_PARENT | if is_root { B3_ROOT } else { 0 };
    let out = b3_compress_ctr(key, &block, 64, 0, flags);
    let mut words = [0u32; 8];
    words.copy_from_slice(&out[..8]);
    words
}

pub fn blake3_hash_full(input: &[u8]) -> [u8; 32] {
    let words = b3_subtree(input, 0, &B3_IV, 0, true);
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_le_bytes());
    }
    out
}

pub fn blake3_derive_key_bytes(
    context: &[u8],
    material: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, String> {
    if out_len > 32 {
        return Err("blake3 output too large".to_string());
    }
    let ctx_words = b3_subtree(context, 0, &B3_IV, B3_DERIVE_KEY_CONTEXT, true);
    let out_words = b3_subtree(material, 0, &ctx_words, B3_DERIVE_KEY_MATERIAL, true);
    let mut bytes = Vec::with_capacity(32);
    for w in out_words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    bytes.truncate(out_len);
    Ok(bytes)
}

pub fn blake3_derive_key(context: &str, material: &[u8], out_len: usize) -> Result<Vec<u8>, String> {
    blake3_derive_key_bytes(context.as_bytes(), material, out_len)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ss2022Method {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Ss2022Method {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Some(Self::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Some(Self::Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    pub fn key_len(&self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    pub fn cipher_kind(&self) -> SsCipherKind {
        match self {
            Self::Aes128Gcm => SsCipherKind::Aes128Gcm,
            Self::Aes256Gcm => SsCipherKind::Aes256Gcm,
            Self::ChaCha20Poly1305 => SsCipherKind::Chacha20Poly1305,
        }
    }
}

pub fn decode_psk(password: &str, expected_len: usize) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(password.trim().as_bytes())
        .map_err(|e| format!("invalid shadowsocks 2022 psk base64: {e}"))?;
    if raw.len() < expected_len {
        return Err(format!(
            "shadowsocks 2022 psk is too short: {} < {}",
            raw.len(),
            expected_len
        ));
    }
    if raw.len() > expected_len {
        let digest = Sha256::digest(&raw);
        return Ok(digest[..expected_len].to_vec());
    }
    Ok(raw)
}

pub fn parse_psk_list(password: &str, klen: usize) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    for part in password.split(':') {
        if part.is_empty() {
            return Err("empty shadowsocks 2022 psk in key list".to_string());
        }
        out.push(decode_psk(part, klen)?);
    }
    if out.is_empty() {
        return Err("missing shadowsocks 2022 psk".to_string());
    }
    Ok(out)
}

pub fn user_key_hash16(key: &[u8]) -> Result<[u8; 16], String> {
    let words = b3_hash_small(key, &B3_IV, 0)?;
    let mut out = [0u8; 16];
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_le_bytes());
    }
    Ok(out)
}

pub(crate) fn identity_subkey(server_psk: &[u8], salt: &[u8], klen: usize) -> Result<Vec<u8>, String> {
    let mut material = Vec::with_capacity(server_psk.len() + salt.len());
    material.extend_from_slice(server_psk);
    material.extend_from_slice(salt);
    blake3_derive_key(
        "shadowsocks 2022 identity subkey",
        &material,
        klen,
    )
}

pub fn session_key(psk: &[u8], salt: &[u8], out_len: usize) -> Result<Vec<u8>, String> {
    let mut material = Vec::with_capacity(psk.len() + salt.len());
    material.extend_from_slice(psk);
    material.extend_from_slice(salt);
    blake3_derive_key("shadowsocks 2022 session subkey", &material, out_len)
}

pub fn make_stream_cipher(method: Ss2022Method, key: &[u8]) -> Result<AeadCipher, String> {
    AeadCipher::new(method.cipher_kind(), key)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

static REPLAY_SALTS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<Vec<u8>, u64>>> =
    std::sync::OnceLock::new();

fn check_and_store_salt(salt: &[u8]) -> bool {
    static REPLAY_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    let _guard = REPLAY_LOCK.get_or_init(|| std::sync::Mutex::new(())).lock().unwrap();
    let cell = REPLAY_SALTS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut map = cell.lock().unwrap();
    let now = now_unix();
    if map.len() >= 4096 || (map.len() > 0 && map.len() % 256 == 0) {
        map.retain(|_, exp| *exp > now);
    }
    if let Some(exp) = map.get(salt) {
        if *exp > now {
            return false;
        }
    }
    if map.len() >= 65536 {
        map.retain(|_, exp| *exp > now);
        if map.len() >= 65536 {
            return false;
        }
    }
    map.insert(salt.to_vec(), now + 60);
    true
}

fn timestamp_ok(epoch: u64) -> bool {
    let now = now_unix();
    now.abs_diff(epoch) <= 30
}

pub struct ServerAuth {
    pub method: Ss2022Method,
    pub psk: Vec<u8>,
    pub klen: usize,
    pub request_salt: Vec<u8>,
    pub rest_len: usize,
    pub dec_cipher: AeadCipher,
    pub consumed: usize,
}

pub fn try_match_server(
    user: &crate::users::UserEntry,
    bs: &[u8],
    multi_server_psk: Option<&[u8]>,
) -> Result<Option<ServerAuth>, String> {
    let Some(method) = Ss2022Method::from_str(&user.cipher) else {
        return Ok(None);
    };
    let klen = method.key_len();
    let psk = decode_psk(&user.password, klen)?;
    let salt = &bs[..bs.len().min(klen)];
    if salt.len() < klen {
        return Ok(None);
    }
    let (fixed_start, consumed) = if let Some(server_psk) = multi_server_psk {
        if bs.len() < klen + 16 + 27 {
            return Ok(None);
        }
        let mut id_block = [0u8; 16];
        id_block.copy_from_slice(&bs[klen..klen + 16]);
        let subkey = identity_subkey(server_psk, salt, klen)?;
        aes_ecb_block(&subkey, &mut id_block, false)?;
        let expected = user_key_hash16(&psk)?;
        if id_block != expected {
            return Ok(None);
        }
        (klen + 16, klen + 16 + 27)
    } else {
        if bs.len() < klen + 27 {
            return Ok(None);
        }
        (klen, klen + 27)
    };
    let key = session_key(&psk, salt, klen)?;
    let cipher = make_stream_cipher(method, &key)?;
    let ct = &bs[fixed_start..consumed];
    let Ok(pt) = cipher.open(&[0u8; 12], ct) else {
        return Ok(None);
    };
    if pt.len() != 11 || pt[0] != 0 {
        return Ok(None);
    }
    let epoch = u64::from_be_bytes([
        pt[1], pt[2], pt[3], pt[4], pt[5], pt[6], pt[7], pt[8],
    ]);
    if !timestamp_ok(epoch) {
        return Ok(None);
    }
    if !check_and_store_salt(salt) {
        return Ok(None);
    }
    let rest_len = u16::from_be_bytes([pt[9], pt[10]]) as usize;
    Ok(Some(ServerAuth {
        method,
        psk,
        klen,
        request_salt: salt.to_vec(),
        rest_len,
        dec_cipher: cipher,
        consumed,
    }))
}

enum DecState {
    ResponseSalt,
    ResponseFixed,
    ResponsePayload(usize),
    DataNeedLen,
    DataNeedPayload(usize),
    Eof,
}

struct Dec {
    psk: Vec<u8>,
    method: Ss2022Method,
    cipher: Option<AeadCipher>,
    nonce: [u8; 12],
    raw: Vec<u8>,
    plain: Vec<u8>,
    plain_pos: usize,
    state: DecState,
    eof: bool,
    klen: usize,
    request_salt: Vec<u8>,
}

impl Dec {
    fn process(&mut self) -> Result<(), String> {
        loop {
            if self.eof {
                return Ok(());
            }
            if self.plain_pos < self.plain.len() {
                return Ok(());
            }
            match &self.state {
                DecState::ResponseSalt => {
                    if self.raw.len() < self.klen {
                        return Ok(());
                    }
                    let salt: Vec<u8> = self.raw.drain(..self.klen).collect();
                    let key = session_key(&self.psk, &salt, self.klen)?;
                    self.cipher = Some(make_stream_cipher(self.method, &key)?);
                    self.nonce = [0u8; 12];
                    self.state = DecState::ResponseFixed;
                }
                DecState::ResponseFixed => {
                    let need = (1 + 8 + self.klen + 2) + 16;
                    if self.raw.len() < need {
                        return Ok(());
                    }
                    let ct: Vec<u8> = self.raw.drain(..need).collect();
                    let cipher = self.cipher.as_ref().ok_or("ss2022 cipher not ready")?;
                    let pt = cipher.open(&self.nonce, &ct)?;
                    increment_nonce(&mut self.nonce);
                    if pt.len() != 1 + 8 + self.klen + 2 || pt[0] != 1 {
                        return Err("invalid shadowsocks 2022 response header".to_string());
                    }
                    let epoch = u64::from_be_bytes([
                        pt[1], pt[2], pt[3], pt[4], pt[5], pt[6], pt[7], pt[8],
                    ]);
                    if !timestamp_ok(epoch) {
                        return Err("invalid shadowsocks 2022 response timestamp".to_string());
                    }
                    let rs = &pt[9..9 + self.klen];
                    if rs != self.request_salt.as_slice() {
                        return Err("invalid shadowsocks 2022 request salt echo".to_string());
                    }
                    let len = u16::from_be_bytes([pt[9 + self.klen], pt[10 + self.klen]]) as usize;
                    self.state = DecState::ResponsePayload(len);
                }
                DecState::ResponsePayload(len) => {
                    let len = *len;
                    let need = len + 16;
                    if self.raw.len() < need {
                        return Ok(());
                    }
                    let ct: Vec<u8> = self.raw.drain(..need).collect();
                    let cipher = self.cipher.as_ref().ok_or("ss2022 cipher not ready")?;
                    let pt = cipher.open(&self.nonce, &ct)?;
                    increment_nonce(&mut self.nonce);
                    self.plain = pt;
                    self.plain_pos = 0;
                    self.state = DecState::DataNeedLen;
                }
                DecState::DataNeedLen => {
                    if self.raw.len() < 18 {
                        return Ok(());
                    }
                    let ct: Vec<u8> = self.raw.drain(..18).collect();
                    let cipher = self.cipher.as_ref().ok_or("ss2022 cipher not ready")?;
                    let pt = cipher.open(&self.nonce, &ct)?;
                    increment_nonce(&mut self.nonce);
                    if pt.len() != 2 {
                        return Err("invalid shadowsocks 2022 chunk length".to_string());
                    }
                    let payload_len = u16::from_be_bytes([pt[0], pt[1]]) as usize;
                    self.state = DecState::DataNeedPayload(payload_len + 16);
                }
                DecState::DataNeedPayload(size) => {
                    let size = *size;
                    if self.raw.len() < size {
                        return Ok(());
                    }
                    let ct: Vec<u8> = self.raw.drain(..size).collect();
                    let cipher = self.cipher.as_ref().ok_or("ss2022 cipher not ready")?;
                    let pt = cipher.open(&self.nonce, &ct)?;
                    increment_nonce(&mut self.nonce);
                    self.plain = pt;
                    self.plain_pos = 0;
                    self.state = DecState::DataNeedLen;
                }
                DecState::Eof => {
                    self.eof = true;
                    return Ok(());
                }
            }
        }
    }
}

struct ServerHandshake {
    response_salt: Vec<u8>,
    request_salt: Vec<u8>,
}

struct Enc {
    cipher: AeadCipher,
    nonce: [u8; 12],
    max_chunk: usize,
    handshake: Option<ServerHandshake>,
}

impl Enc {
    fn encode(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        if let Some(hs) = self.handshake.take() {
            let payload = &payload[..payload.len().min(u16::MAX as usize)];
            let mut fixed = Vec::with_capacity(1 + 8 + hs.request_salt.len() + 2);
            fixed.push(1u8);
            fixed.extend_from_slice(&now_unix().to_be_bytes());
            fixed.extend_from_slice(&hs.request_salt);
            fixed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            let ct0 = self.cipher.seal(&self.nonce, &fixed)?;
            increment_nonce(&mut self.nonce);
            let ct1 = self.cipher.seal(&self.nonce, payload)?;
            increment_nonce(&mut self.nonce);
            let mut out =
                Vec::with_capacity(hs.response_salt.len() + ct0.len() + ct1.len());
            out.extend_from_slice(&hs.response_salt);
            out.extend_from_slice(&ct0);
            out.extend_from_slice(&ct1);
            return Ok(out);
        }
        let payload_len = payload.len() as u16;
        let len_ct = self.cipher.seal(&self.nonce, &payload_len.to_be_bytes())?;
        increment_nonce(&mut self.nonce);
        let body = self.cipher.seal(&self.nonce, payload)?;
        increment_nonce(&mut self.nonce);
        let mut out = Vec::with_capacity(len_ct.len() + body.len());
        out.extend_from_slice(&len_ct);
        out.extend_from_slice(&body);
        Ok(out)
    }
}

pub struct Ss2022Stream {
    inner: BoxedStream,
    dec: Dec,
    enc: Enc,
    out: Vec<u8>,
    out_pos: usize,
    accepted: Option<usize>,
}

impl Ss2022Stream {
    fn new(
        inner: BoxedStream,
        dec: Dec,
        enc: Enc,
    ) -> Self {
        Self {
            inner,
            dec,
            enc,
            out: Vec::new(),
            out_pos: 0,
            accepted: None,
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
                        "ss2022 stream write zero",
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

impl AsyncRead for Ss2022Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            this.dec
                .process()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if this.dec.plain_pos < this.dec.plain.len() {
                let n = std::cmp::min(out.remaining(), this.dec.plain.len() - this.dec.plain_pos);
                out.put_slice(&this.dec.plain[this.dec.plain_pos..this.dec.plain_pos + n]);
                this.dec.plain_pos += n;
                if this.dec.plain_pos >= this.dec.plain.len() {
                    this.dec.plain.clear();
                    this.dec.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.dec.eof {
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
                        if matches!(this.dec.state, DecState::DataNeedLen) && this.dec.raw.is_empty() {
                            this.dec.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "shadowsocks 2022 stream closed mid-chunk",
                        )));
                    }
                    this.dec.raw.extend_from_slice(&tmp[..n]);
                }
            }
        }
    }
}

impl AsyncWrite for Ss2022Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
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
            let chunk = std::cmp::min(buf.len(), this.enc.max_chunk);
            let frame = this
                .enc
                .encode(&buf[..chunk])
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
        if this.out_pos < this.out.len() {
            match this.drain_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub async fn complete_server(
    mut stream: BoxedStream,
    auth: ServerAuth,
    leftover: Vec<u8>,
) -> Result<(BoxedStream, Destination), String> {
    let need = auth.rest_len + 16;
    let mut buffered = leftover;
    while buffered.len() < need {
        let mut tmp = [0u8; 4096];
        let n = tokio::time::timeout(std::time::Duration::from_secs(30), stream.read(&mut tmp))
            .await
            .map_err(|_| "shadowsocks 2022 request read timeout".to_string())?
            .map_err(|e| format!("failed to read shadowsocks 2022 request: {e}"))?;
        if n == 0 {
            return Err("unexpected eof in shadowsocks 2022 handshake".to_string());
        }
        buffered.extend_from_slice(&tmp[..n]);
    }
    let ct: Vec<u8> = buffered.drain(..need).collect();
    let mut nonce = [0u8; 12];
    increment_nonce(&mut nonce);
    let pt = auth.dec_cipher.open(&nonce, &ct)?;
    let mut pos = 0usize;
    let (addr, port) = read_ss_addr_from_slice(&pt, &mut pos)?;
    if pos + 2 > pt.len() {
        return Err("truncated shadowsocks 2022 padding length".to_string());
    }
    let padding_len = u16::from_be_bytes([pt[pos], pt[pos + 1]]) as usize;
    pos += 2;
    if pos + padding_len > pt.len() {
        return Err("invalid shadowsocks 2022 padding".to_string());
    }
    if padding_len == 0 && pos == pt.len() {
        return Err("shadowsocks 2022 request lacks payload or padding".to_string());
    }
    pos += padding_len;
    let initial_payload = pt[pos..].to_vec();

    let mut send_salt = vec![0u8; auth.klen];
    rand::thread_rng().fill_bytes(&mut send_salt);
    let resp_key = session_key(&auth.psk, &send_salt, auth.klen)?;
    let resp_cipher = make_stream_cipher(auth.method, &resp_key)?;
    let mut dec_nonce = [0u8; 12];
    increment_nonce(&mut dec_nonce);
    increment_nonce(&mut dec_nonce);
    let dec = Dec {
        psk: auth.psk.clone(),
        method: auth.method,
        cipher: Some(auth.dec_cipher),
        nonce: dec_nonce,
        raw: buffered,
        plain: initial_payload,
        plain_pos: 0,
        state: DecState::DataNeedLen,
        eof: false,
        klen: auth.klen,
        request_salt: auth.request_salt.clone(),
    };
    let enc = Enc {
        cipher: resp_cipher,
        nonce: [0u8; 12],
        max_chunk: 0x3fff,
        handshake: Some(ServerHandshake {
            response_salt: send_salt,
            request_salt: auth.request_salt,
        }),
    };
    let target = Destination::new(addr, port);
    Ok((Box::new(Ss2022Stream::new(stream, dec, enc)), target))
}

pub async fn client_connect(
    mut stream: BoxedStream,
    method: Ss2022Method,
    password: &str,
    target: &Destination,
) -> Result<BoxedStream, String> {
    let klen = method.key_len();
    let psk_list = parse_psk_list(password, klen)?;
    if psk_list.len() > 1 && method == Ss2022Method::ChaCha20Poly1305 {
        return Err("shadowsocks 2022 multi-user does not support chacha20".to_string());
    }
    let psk = psk_list.last().unwrap().clone();
    let mut request_salt = vec![0u8; klen];
    rand::thread_rng().fill_bytes(&mut request_salt);
    let key = session_key(&psk, &request_salt, klen)?;
    let cipher = make_stream_cipher(method, &key)?;
    let mut rest = Vec::with_capacity(32);
    write_ss_addr(&mut rest, &target.address, target.port);
    let padding_len = (rand::random::<u8>() % 32) as usize + 1;
    rest.extend_from_slice(&(padding_len as u16).to_be_bytes());
    let pad_start = rest.len();
    rest.resize(pad_start + padding_len, 0);
    rand::thread_rng().fill_bytes(&mut rest[pad_start..]);
    let mut header = vec![0u8; 1 + 8 + 2];
    header[0] = 0;
    header[1..9].copy_from_slice(&now_unix().to_be_bytes());
    header[9..11].copy_from_slice(&(rest.len() as u16).to_be_bytes());
    let ct0 = cipher.seal(&[0u8; 12], &header)?;
    let mut nonce1 = [0u8; 12];
    increment_nonce(&mut nonce1);
    let ct1 = cipher.seal(&nonce1, &rest)?;
    let mut frame = Vec::with_capacity(klen + ct0.len() + ct1.len() + 16 * psk_list.len());
    frame.extend_from_slice(&request_salt);
    for i in 0..psk_list.len().saturating_sub(1) {
        let subkey = identity_subkey(&psk_list[i], &request_salt, klen)?;
        let hash = user_key_hash16(&psk_list[i + 1])?;
        let mut block = hash;
        aes_ecb_block(&subkey, &mut block, true)?;
        frame.extend_from_slice(&block);
    }
    frame.extend_from_slice(&ct0);
    frame.extend_from_slice(&ct1);
    stream
        .write_all(&frame)
        .await
        .map_err(|e| format!("failed to write shadowsocks 2022 header: {e}"))?;

    let mut nonce2 = [0u8; 12];
    increment_nonce(&mut nonce2);
    increment_nonce(&mut nonce2);
    let dec = Dec {
        psk: psk.clone(),
        method,
        cipher: None,
        nonce: [0u8; 12],
        raw: Vec::new(),
        plain: Vec::new(),
        plain_pos: 0,
        state: DecState::ResponseSalt,
        eof: false,
        klen,
        request_salt,
    };
    let enc = Enc {
        cipher,
        nonce: nonce2,
        max_chunk: 0x3fff,
        handshake: None,
    };
    Ok(Box::new(Ss2022Stream::new(stream, dec, enc)))
}

pub(crate) fn aes_ecb_block(psk: &[u8], block: &mut [u8; 16], encrypt: bool) -> Result<(), String> {
    if psk.len() == 16 {
        let cipher = aes::Aes128::new_from_slice(psk).map_err(|e| e.to_string())?;
        let mut ga = GenericArray::clone_from_slice(block);
        if encrypt {
            cipher.encrypt_block(&mut ga);
        } else {
            cipher.decrypt_block(&mut ga);
        }
        block.copy_from_slice(&ga);
    } else if psk.len() == 32 {
        let cipher = aes::Aes256::new_from_slice(psk).map_err(|e| e.to_string())?;
        let mut ga = GenericArray::clone_from_slice(block);
        if encrypt {
            cipher.encrypt_block(&mut ga);
        } else {
            cipher.decrypt_block(&mut ga);
        }
        block.copy_from_slice(&ga);
    } else {
        return Err("invalid aes psk length".to_string());
    }
    Ok(())
}

pub fn xchacha_seal_pub(key: &[u8], nonce: &[u8; 24], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    xchacha_seal(key, nonce, plaintext)
}

pub fn xchacha_open_pub(key: &[u8], nonce: &[u8; 24], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    xchacha_open(key, nonce, ciphertext)
}

fn xchacha_seal(key: &[u8], nonce: &[u8; 24], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    let cipher = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| e.to_string())?;
    cipher
        .encrypt(nonce.into(), plaintext)
        .map_err(|e| e.to_string())
}

fn xchacha_open(key: &[u8], nonce: &[u8; 24], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    let cipher = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| e.to_string())?;
    cipher
        .decrypt(nonce.into(), ciphertext)
        .map_err(|e| e.to_string())
}

const SW_BLOCK_BIT_LOG: u32 = 6;
const SW_RING_BLOCKS: usize = 128;
const SW_BLOCK_MASK: usize = SW_RING_BLOCKS - 1;
const SW_BIT_MASK: u64 = (1 << SW_BLOCK_BIT_LOG) - 1;
const SW_SIZE: u64 = (SW_RING_BLOCKS as u64 - 1) * (1 << SW_BLOCK_BIT_LOG);

struct SlidingWindow {
    last: u64,
    ring: [u64; SW_RING_BLOCKS],
}

impl Default for SlidingWindow {
    fn default() -> Self {
        Self {
            last: 0,
            ring: [0u64; SW_RING_BLOCKS],
        }
    }
}

impl SlidingWindow {
    fn check(&self, counter: u64) -> bool {
        if counter > self.last {
            return true;
        }
        if self.last - counter > SW_SIZE {
            return false;
        }
        let block_index = ((counter >> SW_BLOCK_BIT_LOG) as usize) & SW_BLOCK_MASK;
        let bit_index = counter & SW_BIT_MASK;
        (self.ring[block_index] >> bit_index) & 1 == 0
    }

    fn add(&mut self, counter: u64) {
        if counter > self.last {
            let mut last_block = self.last >> SW_BLOCK_BIT_LOG;
            let block_index = counter >> SW_BLOCK_BIT_LOG;
            let diff = (block_index - last_block).min(SW_RING_BLOCKS as u64) as usize;
            for _ in 0..diff {
                last_block = (last_block + 1) & SW_BLOCK_MASK as u64;
                self.ring[last_block as usize] = 0;
            }
            self.last = counter;
        }
        let block_index = ((counter >> SW_BLOCK_BIT_LOG) as usize) & SW_BLOCK_MASK;
        let bit_index = counter & SW_BIT_MASK;
        self.ring[block_index] |= 1 << bit_index;
    }

    fn check_and_add(&mut self, counter: u64) -> bool {
        if !self.check(counter) {
            return false;
        }
        self.add(counter);
        true
    }
}

struct UdpSession {
    session_id: u64,
    remote_session_id: u64,
    packet_id: AtomicU64,
    cipher: AeadCipher,
    method: Ss2022Method,
    psk: Vec<u8>,
    window: Mutex<SlidingWindow>,
    last_active: AtomicU64,
}

pub struct Ss2022UdpServer {
    method: Ss2022Method,
    psk: Vec<u8>,
    multi: bool,
    user_map: HashMap<[u8; 16], (usize, Vec<u8>)>,
    sessions: Mutex<HashMap<u64, Arc<UdpSession>>>,
    last_clean: AtomicU64,
}

pub struct DecryptedSs2022Udp {
    pub target: Destination,
    pub payload: Vec<u8>,
    pub session_id: u64,
    pub user_index: usize,
}

impl Ss2022UdpServer {
    pub fn new(method: Ss2022Method, password: &str) -> Result<Self, String> {
        let psk = decode_psk(password, method.key_len())?;
        Ok(Self {
            method,
            psk,
            multi: false,
            user_map: HashMap::new(),
            sessions: Mutex::new(HashMap::new()),
            last_clean: AtomicU64::new(0),
        })
    }

    pub fn is_multi(&self) -> bool {
        self.multi
    }

    pub fn new_multi(
        method: Ss2022Method,
        server_password: &str,
        user_passwords: &[String],
    ) -> Result<Self, String> {
        if method == Ss2022Method::ChaCha20Poly1305 {
            return Err("shadowsocks 2022 multi-user does not support chacha20".to_string());
        }
        let klen = method.key_len();
        let server_psk = decode_psk(server_password, klen)?;
        let mut user_map = HashMap::new();
        for (idx, pw) in user_passwords.iter().enumerate() {
            let key = decode_psk(pw, klen)?;
            let hash = user_key_hash16(&key)?;
            user_map.insert(hash, (idx, key));
        }
        Ok(Self {
            method,
            psk: server_psk,
            multi: true,
            user_map,
            sessions: Mutex::new(HashMap::new()),
            last_clean: AtomicU64::new(0),
        })
    }

    pub fn decrypt(&self, packet: &[u8]) -> Result<DecryptedSs2022Udp, String> {
        let klen = self.method.key_len();
        if packet.len() < 30 {
            return Err("shadowsocks 2022 udp packet too short".to_string());
        }
        if packet.len() > 65535 {
            return Err("shadowsocks 2022 udp packet too large".to_string());
        }
        let mut user_index = 0usize;
        let (client_session_id, packet_id, session_salt, user_psk, payload_plain): (
            u64,
            u64,
            [u8; 8],
            Vec<u8>,
            Vec<u8>,
        ) = match self.method {
            Ss2022Method::ChaCha20Poly1305 => {
                if packet.len() < 24 + 16 {
                    return Err("shadowsocks 2022 chacha udp packet too short".to_string());
                }
                let mut nonce = [0u8; 24];
                nonce.copy_from_slice(&packet[..24]);
                let pt = xchacha_open(&self.psk, &nonce, &packet[24..])?;
                if pt.len() < 16 {
                    return Err("shadowsocks 2022 chacha udp payload too short".to_string());
                }
                let mut sid_bytes = [0u8; 8];
                sid_bytes.copy_from_slice(&pt[..8]);
                let sid = u64::from_be_bytes(sid_bytes);
                let packet_id = u64::from_be_bytes(pt[8..16].try_into().unwrap());
                (sid, packet_id, sid_bytes, self.psk.clone(), pt[16..].to_vec())
            }
            _ => {
                let mut header = [0u8; 16];
                header.copy_from_slice(&packet[..16]);
                aes_ecb_block(&self.psk, &mut header, false)?;
                let mut sid_bytes = [0u8; 8];
                sid_bytes.copy_from_slice(&header[..8]);
                let sid = u64::from_be_bytes(sid_bytes);
                let packet_id = u64::from_be_bytes(header[8..16].try_into().unwrap());
                let mut user_psk = self.psk.clone();
                let mut offset = 16usize;
                if self.multi {
                    if packet.len() < 32 + 16 {
                        return Err("shadowsocks 2022 multi-user udp packet too short".to_string());
                    }
                    let mut id_block = [0u8; 16];
                    id_block.copy_from_slice(&packet[16..32]);
                    aes_ecb_block(&self.psk, &mut id_block, false)?;
                    for i in 0..16 {
                        id_block[i] ^= header[i];
                    }
                    let Some((idx, user_key)) = self.user_map.get(&id_block) else {
                        return Err("invalid shadowsocks 2022 multi-user identity".to_string());
                    };
                    user_index = *idx;
                    user_psk = user_key.clone();
                    offset = 32;
                }
                let request_key = session_key(&user_psk, &sid_bytes, klen)?;
                let request_cipher = make_stream_cipher(self.method, &request_key)?;
                let nonce: [u8; 12] = header[4..16].try_into().unwrap();
                let pt = request_cipher.open(&nonce, &packet[offset..])?;
                (sid, packet_id, sid_bytes, user_psk, pt)
            }
        };
        if payload_plain.first() != Some(&0u8) {
            return Err("invalid shadowsocks 2022 udp header type".to_string());
        }
        if payload_plain.len() < 1 + 8 + 2 {
            return Err("shadowsocks 2022 udp payload too short".to_string());
        }
        let epoch = u64::from_be_bytes(payload_plain[1..9].try_into().unwrap());
        if !timestamp_ok(epoch) {
            return Err("invalid shadowsocks 2022 udp timestamp".to_string());
        }
        let mut pos = 9usize;
        let padding_len = u16::from_be_bytes([payload_plain[pos], payload_plain[pos + 1]]) as usize;
        pos += 2;
        if pos + padding_len > payload_plain.len() {
            return Err("invalid shadowsocks 2022 udp padding".to_string());
        }
        pos += padding_len;
        let (addr, port) = read_ss_addr_from_slice(&payload_plain, &mut pos)?;
        let target = Destination::new(addr, port);
        self.commit_session(client_session_id, &session_salt, packet_id, &user_psk)?;
        Ok(DecryptedSs2022Udp {
            target,
            payload: payload_plain[pos..].to_vec(),
            session_id: client_session_id,
            user_index,
        })
    }

    fn commit_session(
        &self,
        client_session_id: u64,
        client_session_salt: &[u8],
        packet_id: u64,
        user_psk: &[u8],
    ) -> Result<Arc<UdpSession>, String> {
        let now = now_unix();
        let mut map = self.sessions.lock().unwrap();
        if let Some(s) = map.get(&client_session_id) {
            if !s.window.lock().unwrap().check_and_add(packet_id) {
                return Err("shadowsocks 2022 udp packet id not unique".to_string());
            }
            s.last_active.store(now, Ordering::Relaxed);
            return Ok(s.clone());
        }
        let last_clean = self.last_clean.load(Ordering::Relaxed);
        if now.saturating_sub(last_clean) > 30
            && self
                .last_clean
                .compare_exchange(last_clean, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            map.retain(|_, s| now.saturating_sub(s.last_active.load(Ordering::Relaxed)) <= 500);
        }
        let mut sid_bytes = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut sid_bytes);
        let session_id = u64::from_be_bytes(sid_bytes);
        let _ = client_session_salt;
        let key = session_key(user_psk, &sid_bytes, self.method.key_len())?;
        let cipher = make_stream_cipher(self.method, &key)?;
        let mut window = SlidingWindow::default();
        if !window.check_and_add(packet_id) {
            return Err("shadowsocks 2022 udp packet id not unique".to_string());
        }
        let sess = Arc::new(UdpSession {
            session_id,
            remote_session_id: client_session_id,
            packet_id: AtomicU64::new(0),
            cipher,
            method: self.method,
            psk: user_psk.to_vec(),
            window: Mutex::new(window),
            last_active: AtomicU64::new(now),
        });
        map.insert(client_session_id, sess.clone());
        Ok(sess)
    }

    pub fn encrypt_response(
        &self,
        session_id: u64,
        source: &Destination,
        payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        let session = {
            let map = self.sessions.lock().unwrap();
            map.get(&session_id).cloned()
        }
        .ok_or_else(|| "unknown shadowsocks 2022 udp session".to_string())?;
        session.last_active.store(now_unix(), Ordering::Relaxed);
        let packet_id = session.packet_id.fetch_add(1, Ordering::Relaxed) + 1;
        let mut padding = Vec::new();
        let padding_len = 0u16;
        if source.port == 53 && padding_len == 0 {
            // allow no padding for ordinary packets
        }
        let mut hdr = Vec::with_capacity(1 + 8 + 8 + 2 + 16);
        hdr.push(1u8);
        hdr.extend_from_slice(&now_unix().to_be_bytes());
        hdr.extend_from_slice(&session.remote_session_id.to_be_bytes());
        hdr.extend_from_slice(&padding_len.to_be_bytes());
        hdr.append(&mut padding);
        write_ss_addr(&mut hdr, &source.address, source.port);
        hdr.extend_from_slice(payload);
        match session.method {
            Ss2022Method::ChaCha20Poly1305 => {
                let mut nonce = [0u8; 24];
                rand::thread_rng().fill_bytes(&mut nonce);
                let mut plain = Vec::with_capacity(16 + hdr.len());
                plain.extend_from_slice(&session.session_id.to_be_bytes());
                plain.extend_from_slice(&packet_id.to_be_bytes());
                plain.extend_from_slice(&hdr);
                let ct = xchacha_seal(&session.psk, &nonce, &plain)?;
                let mut out = Vec::with_capacity(24 + ct.len());
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&ct);
                Ok(out)
            }
            _ => {
                let mut header = [0u8; 16];
                header[..8].copy_from_slice(&session.session_id.to_be_bytes());
                header[8..].copy_from_slice(&packet_id.to_be_bytes());
                let nonce: [u8; 12] = header[4..16].try_into().unwrap();
                let ct = session.cipher.seal(&nonce, &hdr)?;
                let mut out = Vec::with_capacity(16 + ct.len());
                out.extend_from_slice(&header);
                out.extend_from_slice(&ct);
                let mut hdr16 = [0u8; 16];
                hdr16.copy_from_slice(&out[..16]);
                aes_ecb_block(&session.psk, &mut hdr16, true)?;
                out[..16].copy_from_slice(&hdr16);
                Ok(out)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_hash_vectors() {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(
            hex(&blake3_hash_full(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            hex(&blake3_hash_full(b"abc")),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
    }

    #[test]
    fn blake3_derive_key_vectors() {
        let mut material = Vec::new();
        for i in 0..64u8 {
            material.push(i);
        }
        let out = blake3_derive_key(
            "shadowsocks 2022 session subkey",
            &material,
            32,
        )
        .unwrap();
        assert_eq!(
            crate::util::hex_encode(&out),
            "374fca03e4dae7f998fd7e59c1edfcc8e3197f4db1c19ca1671be3b66a92ddda"
        );
        let out = blake3_derive_key("shadowsocks 2022 session subkey", b"short", 32).unwrap();
        assert_eq!(
            crate::util::hex_encode(&out),
            "2a11a30b8db54da3143572e57fb26a7b16f7bd808952c9d961e3b3878d81cd9b"
        );
        let out = blake3_derive_key(
            "shadowsocks 2022 identity subkey",
            &material,
            32,
        )
        .unwrap();
        assert_eq!(
            crate::util::hex_encode(&out),
            "28b2ce924944211fba7a70ee77a36e219a864b6bad4f5e18b7edf7cd8bd342fe"
        );
    }
}

pub struct Ss2022UdpClient {
    method: Ss2022Method,
    psk: Vec<u8>,
    outer_psk: Vec<u8>,
    psk_list: Vec<Vec<u8>>,
    session_id: u64,
    packet_id: AtomicU64,
    enc_cipher: AeadCipher,
    remote_ciphers: Mutex<HashMap<u64, AeadCipher>>,
    remote_windows: Mutex<HashMap<u64, SlidingWindow>>,
}

impl Ss2022UdpClient {
    pub fn new(method: Ss2022Method, password: &str) -> Result<Arc<Self>, String> {
        let klen = method.key_len();
        let psk_list = parse_psk_list(password, klen)?;
        if psk_list.len() > 1 && method == Ss2022Method::ChaCha20Poly1305 {
            return Err("shadowsocks 2022 multi-user does not support chacha20".to_string());
        }
        let psk = psk_list.last().unwrap().clone();
        let outer_psk = psk_list[0].clone();
        let mut sid_bytes = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut sid_bytes);
        let session_id = u64::from_be_bytes(sid_bytes);
        let key = session_key(&psk, &sid_bytes, klen)?;
        let enc_cipher = make_stream_cipher(method, &key)?;
        Ok(Arc::new(Self {
            method,
            psk,
            outer_psk,
            psk_list,
            session_id,
            packet_id: AtomicU64::new(0),
            enc_cipher,
            remote_ciphers: Mutex::new(HashMap::new()),
            remote_windows: Mutex::new(HashMap::new()),
        }))
    }

    pub fn encrypt(&self, target_hdr: &[u8], payload: &[u8]) -> Result<Vec<u8>, String> {
        let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed) + 1;
        let mut body = Vec::with_capacity(1 + 8 + 2 + target_hdr.len() + payload.len());
        body.push(0u8);
        body.extend_from_slice(&now_unix().to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(target_hdr);
        body.extend_from_slice(payload);
        match self.method {
            Ss2022Method::ChaCha20Poly1305 => {
                let mut nonce = [0u8; 24];
                rand::thread_rng().fill_bytes(&mut nonce);
                let mut plain = Vec::with_capacity(16 + body.len());
                plain.extend_from_slice(&self.session_id.to_be_bytes());
                plain.extend_from_slice(&packet_id.to_be_bytes());
                plain.extend_from_slice(&body);
                let ct = xchacha_seal(&self.psk, &nonce, &plain)?;
                let mut out = Vec::with_capacity(24 + ct.len());
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&ct);
                Ok(out)
            }
            _ => {
                let mut header = [0u8; 16];
                header[..8].copy_from_slice(&self.session_id.to_be_bytes());
                header[8..].copy_from_slice(&packet_id.to_be_bytes());
                let nonce: [u8; 12] = header[4..16].try_into().unwrap();
                let ct = self.enc_cipher.seal(&nonce, &body)?;
                let mut out = Vec::with_capacity(16 + 16 * (self.psk_list.len().saturating_sub(1)) + ct.len());
                let mut hdr16 = header;
                aes_ecb_block(&self.outer_psk, &mut hdr16, true)?;
                out.extend_from_slice(&hdr16);
                for i in 0..self.psk_list.len().saturating_sub(1) {
                    let hash = user_key_hash16(&self.psk_list[i + 1])?;
                    let mut block = [0u8; 16];
                    for j in 0..16 {
                        block[j] = hash[j] ^ header[j];
                    }
                    aes_ecb_block(&self.psk_list[i], &mut block, true)?;
                    out.extend_from_slice(&block);
                }
                out.extend_from_slice(&ct);
                Ok(out)
            }
        }
    }

    pub fn decrypt(&self, packet: &[u8]) -> Result<Vec<u8>, String> {
        let klen = self.method.key_len();
        let (server_sid, packet_id, plain): (u64, u64, Vec<u8>) = match self.method {
            Ss2022Method::ChaCha20Poly1305 => {
                if packet.len() < 24 + 16 {
                    return Err("shadowsocks 2022 udp response too short".to_string());
                }
                let mut nonce = [0u8; 24];
                nonce.copy_from_slice(&packet[..24]);
                let pt = xchacha_open(&self.psk, &nonce, &packet[24..])?;
                if pt.len() < 16 {
                    return Err("shadowsocks 2022 udp response too short".to_string());
                }
                let server_sid = u64::from_be_bytes(pt[..8].try_into().unwrap());
                let packet_id = u64::from_be_bytes(pt[8..16].try_into().unwrap());
                (server_sid, packet_id, pt)
            }
            _ => {
                if packet.len() < 16 + 16 {
                    return Err("shadowsocks 2022 udp response too short".to_string());
                }
                let mut header = [0u8; 16];
                header.copy_from_slice(&packet[..16]);
                aes_ecb_block(&self.psk, &mut header, false)?;
                let sid_bytes = header[..8].to_vec();
                let server_sid = u64::from_be_bytes(sid_bytes.as_slice().try_into().unwrap());
                let packet_id = u64::from_be_bytes(header[8..16].try_into().unwrap());
                let nonce: [u8; 12] = header[4..16].try_into().unwrap();
                let pt = {
                    let mut map = self.remote_ciphers.lock().unwrap();
                    if let Some(cipher) = map.get(&server_sid) {
                        cipher.open(&nonce, &packet[16..])?
                    } else {
                        if map.len() >= 4096 {
                            return Err("too many shadowsocks 2022 remote ciphers".to_string());
                        }
                        let key = session_key(&self.psk, &sid_bytes, klen)?;
                        let cipher = make_stream_cipher(self.method, &key)?;
                        let opened = cipher.open(&nonce, &packet[16..])?;
                        map.insert(server_sid, cipher);
                        opened
                    }
                };
                (server_sid, packet_id, pt)
            }
        };
        if plain.is_empty() {
            return Err("empty shadowsocks 2022 udp response".to_string());
        }
        if matches!(self.method, Ss2022Method::ChaCha20Poly1305) && plain.len() < 8 + 8 + 1 + 8 + 8 + 2 {
            return Err("shadowsocks 2022 udp response too short".to_string());
        }
        if !matches!(self.method, Ss2022Method::ChaCha20Poly1305) && plain.len() < 1 + 8 + 8 + 2 {
            return Err("shadowsocks 2022 udp response too short".to_string());
        }
        let (mut pos, header_type, epoch, client_sid, pad_len) = match self.method {
            Ss2022Method::ChaCha20Poly1305 => {
                let mut pos = 16usize;
                let ht = plain[pos];
                pos += 1;
                let epoch = u64::from_be_bytes(plain[pos..pos + 8].try_into().unwrap());
                pos += 8;
                let csid = u64::from_be_bytes(plain[pos..pos + 8].try_into().unwrap());
                pos += 8;
                let pad = u16::from_be_bytes([plain[pos], plain[pos + 1]]) as usize;
                pos += 2;
                (pos, ht, epoch, csid, pad)
            }
            _ => {
                let mut pos = 0usize;
                let ht = plain[pos];
                pos += 1;
                let epoch = u64::from_be_bytes(plain[pos..pos + 8].try_into().unwrap());
                pos += 8;
                let csid = u64::from_be_bytes(plain[pos..pos + 8].try_into().unwrap());
                pos += 8;
                let pad = u16::from_be_bytes([plain[pos], plain[pos + 1]]) as usize;
                pos += 2;
                (pos, ht, epoch, csid, pad)
            }
        };
        if header_type != 1 {
            return Err("invalid shadowsocks 2022 udp response header type".to_string());
        }
        if !timestamp_ok(epoch) {
            return Err("invalid shadowsocks 2022 udp response timestamp".to_string());
        }
        if client_sid != self.session_id {
            return Err("shadowsocks 2022 udp response session mismatch".to_string());
        }
        if pos + pad_len > plain.len() {
            return Err("invalid shadowsocks 2022 udp response padding".to_string());
        }
        {
            let mut wins = self.remote_windows.lock().unwrap();
            if wins.len() > 64 && !wins.contains_key(&server_sid) {
                wins.clear();
            }
            let win = wins.entry(server_sid).or_default();
            if !win.check_and_add(packet_id) {
                return Err("shadowsocks 2022 udp response packet id not unique".to_string());
            }
        }
        pos += pad_len;
        let (_addr, _port) = read_ss_addr_from_slice(&plain, &mut pos)?;
        Ok(plain[pos..].to_vec())
    }
}
