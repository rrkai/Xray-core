use crate::crypto::{increment_nonce, ss_hkdf_sha1, AeadCipher, SsCipherKind};
use crate::proxy::BoxedStream;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub async fn read_uuid16(stream: &mut BoxedStream) -> Result<[u8; 16], String> {
    use tokio::io::AsyncReadExt;
    let mut id = [0u8; 16];
    stream
        .read_exact(&mut id)
        .await
        .map_err(|e| format!("failed to read uuid: {e}"))?;
    Ok(id)
}

/// Outbound VLESS stream: strips the server response header (version + addons) lazily on first read.
pub struct VlessClientStream {
    inner: BoxedStream,
    hdr: Vec<u8>,
    addons_len: Option<usize>,
    done: bool,
    pending: Vec<u8>,
    pending_pos: usize,
}

impl VlessClientStream {
    pub fn new(inner: BoxedStream) -> Self {
        Self {
            inner,
            hdr: Vec::new(),
            addons_len: None,
            done: false,
            pending: Vec::new(),
            pending_pos: 0,
        }
    }
}

impl AsyncRead for VlessClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.pending_pos < this.pending.len() {
                let n = std::cmp::min(out.remaining(), this.pending.len() - this.pending_pos);
                out.put_slice(&this.pending[this.pending_pos..this.pending_pos + n]);
                this.pending_pos += n;
                if this.pending_pos >= this.pending.len() {
                    this.pending.clear();
                    this.pending_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.done {
                return Pin::new(&mut this.inner).poll_read(cx, out);
            }
            let mut tmp = [0u8; 512];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "vlss response closed before header",
                        )));
                    }
                    this.hdr.extend_from_slice(&tmp[..n]);
                    if this.addons_len.is_none() && this.hdr.len() >= 2 {
                        if this.hdr[0] != 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected vless response version {}", this.hdr[0]),
                            )));
                        }
                        this.addons_len = Some(this.hdr[1] as usize);
                    }
                    if let Some(al) = this.addons_len {
                        let total = 2 + al;
                        if this.hdr.len() >= total {
                            this.pending = this.hdr.split_off(total);
                            this.hdr.clear();
                            this.pending_pos = 0;
                            this.done = true;
                            if this.pending.is_empty() {
                                return Pin::new(&mut this.inner).poll_read(cx, out);
                            }
                        }
                    }
                }
            }
        }
    }
}

impl AsyncWrite for VlessClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub fn ss_derive_cipher(
    kind: SsCipherKind,
    key: &[u8],
    salt: &[u8],
) -> Result<AeadCipher, String> {
    let sub = ss_hkdf_sha1(key, salt, kind.key_len());
    AeadCipher::new(kind, &sub)
}

struct SsEnc {
    cipher: AeadCipher,
    nonce: [u8; 24],
    max_chunk: usize,
}

impl SsEnc {
    fn new(cipher: AeadCipher) -> Self {
        Self {
            cipher,
            nonce: [0u8; 24],
            max_chunk: 0x3fff,
        }
    }

    fn encode(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let payload_len = payload.len() as u16;
        let nlen = self.cipher.nonce_len();
        let len_ct = self.cipher.seal(&self.nonce[..nlen], &payload_len.to_be_bytes())?;
        increment_nonce(&mut self.nonce[..nlen]);
        let body = self.cipher.seal(&self.nonce[..nlen], payload)?;
        increment_nonce(&mut self.nonce[..nlen]);
        let mut out = Vec::with_capacity(len_ct.len() + body.len());
        out.extend_from_slice(&len_ct);
        out.extend_from_slice(&body);
        Ok(out)
    }
}

enum DecState {
    Salt,
    NeedLen,
    NeedPayload(usize),
    Eof,
}

struct WaitSalt {
    key: Vec<u8>,
    kind: SsCipherKind,
    salt_len: usize,
    salt: Vec<u8>,
}

struct SsDec {
    wait_salt: Option<WaitSalt>,
    cipher: Option<AeadCipher>,
    nonce: [u8; 24],
    raw: Vec<u8>,
    state: DecState,
    plain: Vec<u8>,
    plain_pos: usize,
    eof: bool,
}

impl SsDec {
    fn process(&mut self) -> Result<(), String> {
        loop {
            if self.eof {
                return Ok(());
            }
            if self.plain_pos < self.plain.len() {
                return Ok(());
            }
            match self.state {
                DecState::Salt => {
                    let Some(ws) = self.wait_salt.as_mut() else {
                        self.state = DecState::NeedLen;
                        continue;
                    };
                    if ws.salt.len() < ws.salt_len {
                        let need = ws.salt_len - ws.salt.len();
                        if self.raw.len() < need {
                            return Ok(());
                        }
                        ws.salt.extend_from_slice(&self.raw[..need]);
                        self.raw.drain(..need);
                    }
                    if ws.salt.len() == ws.salt_len {
                        let kind = ws.kind;
                        let key = ws.key.clone();
                        let salt = ws.salt.clone();
                        self.cipher = Some(ss_derive_cipher(kind, &key, &salt)?);
                        self.wait_salt = None;
                        self.nonce = [0u8; 24];
                        self.state = DecState::NeedLen;
                    }
                }
                DecState::NeedLen => {
                    if self.raw.len() < 18 {
                        return Ok(());
                    }
                    let ct: Vec<u8> = self.raw[..18].to_vec();
                    let cipher = self.cipher.as_ref().ok_or("ss cipher not ready")?;
                    let nlen = cipher.nonce_len();
                    let pt = cipher.open(&self.nonce[..nlen], &ct)?;
                    if pt.len() != 2 {
                        return Err("invalid ss chunk length plaintext".to_string());
                    }
                    let payload_len = u16::from_be_bytes([pt[0], pt[1]]) as usize;
                    increment_nonce(&mut self.nonce[..nlen]);
                    self.raw.drain(..18);
                    self.state = DecState::NeedPayload(payload_len + 16);
                }
                DecState::NeedPayload(n) => {
                    if self.raw.len() < n {
                        return Ok(());
                    }
                    let ct: Vec<u8> = self.raw[..n].to_vec();
                    let cipher = self.cipher.as_ref().ok_or("ss cipher not ready")?;
                    let nlen = cipher.nonce_len();
                    let pt = cipher.open(&self.nonce[..nlen], &ct)?;
                    increment_nonce(&mut self.nonce[..nlen]);
                    self.raw.drain(..n);
                    self.plain = pt;
                    self.plain_pos = 0;
                    self.state = DecState::NeedLen;
                    if !self.plain.is_empty() {
                        return Ok(());
                    }
                }
                DecState::Eof => {
                    self.eof = true;
                    return Ok(());
                }
            }
        }
    }
}

pub struct SsStream {
    inner: BoxedStream,
    dec: SsDec,
    enc: SsEnc,
    out: Vec<u8>,
    out_pos: usize,
    accepted: Option<usize>,
}

impl SsStream {
    pub fn new_client(
        inner: BoxedStream,
        kind: SsCipherKind,
        key: &[u8],
        send_salt: Vec<u8>,
        recv_salt_len: usize,
    ) -> Result<Self, String> {
        let enc_cipher = ss_derive_cipher(kind, key, &send_salt)?;
        Ok(Self {
            inner,
            dec: SsDec {
                wait_salt: Some(WaitSalt {
                    key: key.to_vec(),
                    kind,
                    salt_len: recv_salt_len,
                    salt: Vec::new(),
                }),
                cipher: None,
                nonce: [0u8; 24],
                raw: Vec::new(),
                state: DecState::Salt,
                plain: Vec::new(),
                plain_pos: 0,
                eof: false,
            },
            enc: SsEnc::new(enc_cipher),
            out: Vec::new(),
            out_pos: 0,
            accepted: None,
        })
    }

    pub fn new_server(
        inner: BoxedStream,
        kind: SsCipherKind,
        key: &[u8],
        recv_salt: &[u8],
        send_salt: &[u8],
        prebuffer: Vec<u8>,
    ) -> Result<Self, String> {
        let dec_cipher = ss_derive_cipher(kind, key, recv_salt)?;
        let enc_cipher = ss_derive_cipher(kind, key, send_salt)?;
        Ok(Self {
            inner,
            dec: SsDec {
                wait_salt: None,
                cipher: Some(dec_cipher),
                nonce: [0u8; 24],
                raw: prebuffer,
                state: DecState::NeedLen,
                plain: Vec::new(),
                plain_pos: 0,
                eof: false,
            },
            enc: SsEnc::new(enc_cipher),
            out: Vec::new(),
            out_pos: 0,
            accepted: None,
        })
    }

    fn drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss stream write zero",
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

impl AsyncRead for SsStream {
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
                        if this.dec.wait_salt.is_none()
                            && matches!(this.dec.state, DecState::NeedLen)
                            && this.dec.raw.is_empty()
                        {
                            this.dec.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "shadowsocks stream closed mid-chunk",
                        )));
                    }
                    this.dec.raw.extend_from_slice(&tmp[..n]);
                }
            }
        }
    }
}

impl AsyncWrite for SsStream {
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
