use crate::proxy::BoxedStream;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];

enum ReadMode {
    Initial,
    Framing,
    Raw,
}

struct RespSkip {
    buf: Vec<u8>,
    target: Option<usize>,
}

#[derive(Clone, Debug)]
struct VisionTlsState {
    packets: u32,
    is_tls: bool,
    is_tls12_or_above: bool,
    enable_xtls: bool,
    cipher: u16,
    sh_expected: usize,
    sh_buf: Vec<u8>,
}

impl VisionTlsState {
    fn new() -> Self {
        Self {
            packets: 8,
            is_tls: false,
            is_tls12_or_above: false,
            enable_xtls: false,
            cipher: 0,
            sh_expected: 0,
            sh_buf: Vec::new(),
        }
    }

    fn finish_server_hello(&mut self) {
        if let Some(pos) = find_subslice(&self.sh_buf, &TLS13_SUPPORTED_VERSIONS) {
            let _ = pos;
            if let Some(&sid_len) = self.sh_buf.get(43) {
                let off = 44 + sid_len as usize;
                if off + 2 <= self.sh_buf.len() {
                    self.cipher =
                        u16::from_be_bytes([self.sh_buf[off], self.sh_buf[off + 1]]);
                }
            }
            if self.cipher != 0x1305 {
                self.enable_xtls = true;
            }
        }
        self.packets = 0;
        self.sh_expected = 0;
        self.sh_buf.clear();
    }

    fn filter(&mut self, data: &[u8]) {
        if self.packets == 0 || data.is_empty() {
            return;
        }
        if self.sh_expected > 0 {
            let need = self.sh_expected.saturating_sub(self.sh_buf.len());
            let take = need.min(data.len());
            self.sh_buf.extend_from_slice(&data[..take]);
            if self.sh_buf.len() >= self.sh_expected {
                self.finish_server_hello();
            } else {
                self.packets = self.packets.saturating_sub(1);
            }
            return;
        }
        if data.len() >= 6 {
            if data[..3] == [0x16, 0x03, 0x03] && data[5] == 0x02 {
                self.is_tls = true;
                self.is_tls12_or_above = true;
                let rec_len =
                    (((data[3] as usize) << 8) | data[4] as usize) + 5;
                let rec_len = rec_len.min(16389);
                self.sh_expected = rec_len;
                self.sh_buf.clear();
                let take = rec_len.min(data.len());
                self.sh_buf.extend_from_slice(&data[..take]);
                if data.len() >= 79 {
                    let sid_len = data[43] as usize;
                    let off = 44 + sid_len;
                    if off + 2 <= data.len() {
                        self.cipher = u16::from_be_bytes([data[off], data[off + 1]]);
                    }
                }
                if self.sh_buf.len() >= self.sh_expected {
                    self.finish_server_hello();
                } else {
                    self.packets = self.packets.saturating_sub(1);
                }
                return;
            } else if data[..2] == [0x16, 0x03] && data[5] == 0x01 {
                self.is_tls = true;
            }
        }
        self.packets = self.packets.saturating_sub(1);
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Walk [] bytes as TLS records, optionally continuing `skip` bytes of a record
/// left from an earlier write. Returns the end offset of the last complete
/// application-data record (0 if none or if a handshake record was seen), how
/// many bytes of the trailing record are still missing (-1 if not TLS records),
/// the trailing record type, and the start offset of any trailing partial record
/// header (1-4 bytes) that must be carried into the next write to keep alignment.
fn tls_record_end(buf: &[u8], skip: i32, initial_type: u8) -> (i32, i32, u8, usize) {
    let mut i = skip.max(0) as usize;
    let mut end: i32 = 0;
    let mut typ = initial_type;
    let mut handshake = i > 0 && typ == 0x16;
    if i > 0 && typ == 0x17 && i <= buf.len() {
        end = i as i32;
    }
    while i + 5 <= buf.len() {
        typ = buf[i];
        if typ < 0x14 || typ > 0x17 || buf[i + 1] != 0x03 {
            return (0, -1, 0, buf.len());
        }
        handshake = handshake || typ == 0x16;
        let next = i + 5 + ((buf[i + 3] as usize) << 8 | buf[i + 4] as usize);
        if typ == 0x17 && next <= buf.len() {
            end = next as i32;
        }
        i = next;
    }
    if handshake {
        end = 0;
    }
    if i < buf.len() {
        return (end, -1, 0, i);
    }
    (end, i as i32 - buf.len() as i32, typ, buf.len())
}

/// VLESS Vision (xtls-rprx-vision) framing layer.
///
/// Body framing: an optional first block prefixed with the 16-byte user UUID,
/// followed by blocks of `[command: u8][content_len: u16 BE][padding_len: u16 BE]`
/// `content` bytes and `padding` bytes. Commands 0/1/2 mean continue/end/direct;
/// after end/direct the rest of the stream is passed through unwrapped. Command 2
/// additionally switches both directions to the raw transport once inner TLS 1.3
/// is detected, matching Xray's Vision direct/splice mode.
pub struct VisionStream {
    inner: BoxedStream,
    uuid: [u8; 16],
    inbuf: Vec<u8>,
    inpos: usize,
    mode: ReadMode,
    need_header: bool,
    current_cmd: u8,
    rem_content: usize,
    rem_padding: usize,
    resp_skip: Option<RespSkip>,
    wpending: Vec<u8>,
    wpos: usize,
    write_padding: bool,
    uuid_pending: bool,
    pending_raw_switch: bool,
    testseed: [u32; 4],
    tls: VisionTlsState,
    record_remaining: i32,
    record_type: u8,
    record_carry: Vec<u8>,
}

impl VisionStream {
    pub fn new_server(inner: BoxedStream, uuid: [u8; 16], testseed: &[u32]) -> Self {
        let mut seed = [900u32, 500, 900, 256];
        if testseed.len() >= 4 {
            seed.copy_from_slice(&testseed[..4]);
        }
        Self {
            inner,
            uuid,
            inbuf: Vec::new(),
            inpos: 0,
            mode: ReadMode::Initial,
            need_header: true,
            current_cmd: 0,
            rem_content: 0,
            rem_padding: 0,
            resp_skip: None,
            wpending: Vec::new(),
            wpos: 0,
            write_padding: true,
            uuid_pending: true,
            pending_raw_switch: false,
            testseed: seed,
            tls: VisionTlsState::new(),
            record_remaining: -1,
            record_type: 0,
            record_carry: Vec::new(),
        }
    }

    pub fn new_client(inner: BoxedStream, uuid: [u8; 16], testseed: &[u32]) -> Self {
        Self {
            resp_skip: Some(RespSkip {
                buf: Vec::new(),
                target: None,
            }),
            ..Self::new_server(inner, uuid, testseed)
        }
    }

    fn inner_can_switch(&mut self) -> bool {
        let inner = self.inner.as_any_mut();
        inner.downcast_mut::<crate::reality::RealityClientStream>().is_some()
            || inner
                .downcast_mut::<crate::reality::RealityServerStream>()
                .is_some()
    }

    fn inner_switch_raw_read(&mut self) -> bool {
        let inner = self.inner.as_any_mut();
        if let Some(raw) = inner.downcast_mut::<crate::reality::RealityClientStream>() {
            raw.switch_to_raw_read();
            true
        } else if let Some(raw) = inner.downcast_mut::<crate::reality::RealityServerStream>() {
            raw.switch_to_raw_read();
            true
        } else {
            false
        }
    }

    fn inner_switch_raw_write(&mut self) -> bool {
        let inner = self.inner.as_any_mut();
        if let Some(raw) = inner.downcast_mut::<crate::reality::RealityClientStream>() {
            raw.switch_to_raw_write();
            true
        } else if let Some(raw) = inner.downcast_mut::<crate::reality::RealityServerStream>() {
            raw.switch_to_raw_write();
            true
        } else {
            false
        }
    }

    #[cfg(unix)]
    pub(crate) fn raw_tcp_stream_read(&self) -> Option<&tokio::net::TcpStream> {
        if !matches!(self.mode, ReadMode::Raw) || self.inpos < self.inbuf.len() {
            return None;
        }
        let inner = self.inner.as_any();
        if let Some(raw) = inner.downcast_ref::<crate::reality::RealityServerStream>() {
            return raw.raw_tcp_stream_read();
        }
        if let Some(raw) = inner.downcast_ref::<crate::reality::RealityClientStream>() {
            return raw.raw_tcp_stream_read();
        }
        crate::proxy::unwrap_tcp_stream(&self.inner)
    }

    #[cfg(unix)]
    pub(crate) fn raw_tcp_stream_write(&self) -> Option<&tokio::net::TcpStream> {
        if self.write_padding
            || self.pending_raw_switch
            || !self.wpending.is_empty()
            || self.wpos < self.wpending.len()
        {
            return None;
        }
        let inner = self.inner.as_any();
        if let Some(raw) = inner.downcast_ref::<crate::reality::RealityServerStream>() {
            return raw.raw_tcp_stream_write();
        }
        if let Some(raw) = inner.downcast_ref::<crate::reality::RealityClientStream>() {
            return raw.raw_tcp_stream_write();
        }
        crate::proxy::unwrap_tcp_stream(&self.inner)
    }

    fn filter_plaintext(&mut self, data: &[u8]) {
        self.tls.filter(data);
    }

    fn consume_inbuf(&mut self, n: usize) {
        self.inpos += n;
        if self.inpos >= self.inbuf.len() {
            self.inbuf.clear();
            self.inpos = 0;
        }
    }

    fn compact_inbuf(&mut self) {
        if self.inpos == 0 {
            return;
        }
        if self.inpos >= self.inbuf.len() {
            self.inbuf.clear();
            self.inpos = 0;
            return;
        }
        let len = self.inbuf.len() - self.inpos;
        self.inbuf.copy_within(self.inpos.., 0);
        self.inbuf.truncate(len);
        self.inpos = 0;
    }

    fn poll_refill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        const REFILL_CHUNK: usize = 16384;
        self.compact_inbuf();
        let Self { inner, inbuf, .. } = self;
        inbuf.reserve(REFILL_CHUNK);
        let old_len = inbuf.len();
        let spare = inbuf.spare_capacity_mut();
        let space = spare.len().min(REFILL_CHUNK);
        let mut rb = ReadBuf::uninit(&mut spare[..space]);
        match Pin::new(inner).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n > 0 {
                    // AsyncRead initialized `rb.filled()` bytes in the spare capacity.
                    unsafe { inbuf.set_len(old_len + n) };
                }
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_resp_skip(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut h = match self.resp_skip.take() {
            Some(h) => h,
            None => return Poll::Ready(Ok(())),
        };
        loop {
            if h.target.is_none() {
                if h.buf.len() < 2 {
                    let avail = self.inbuf.len() - self.inpos;
                    if avail == 0 {
                        match self.poll_refill(cx) {
                            Poll::Pending => {
                                self.resp_skip = Some(h);
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "vless response closed before header",
                                )))
                            }
                            Poll::Ready(Ok(_)) => continue,
                        }
                    }
                    let take = (2 - h.buf.len()).min(avail);
                    h.buf
                        .extend_from_slice(&self.inbuf[self.inpos..self.inpos + take]);
                    self.consume_inbuf(take);
                    if h.buf.len() < 2 {
                        continue;
                    }
                }
                if h.buf[0] != 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected vless response version {}", h.buf[0]),
                    )));
                }
                h.target = Some(2 + h.buf[1] as usize);
            }
            let target = h.target.unwrap();
            if h.buf.len() < target {
                let avail = self.inbuf.len() - self.inpos;
                if avail == 0 {
                    match self.poll_refill(cx) {
                        Poll::Pending => {
                            self.resp_skip = Some(h);
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                        Poll::Ready(Ok(_)) => continue,
                    }
                }
                let take = (target - h.buf.len()).min(avail);
                h.buf
                    .extend_from_slice(&self.inbuf[self.inpos..self.inpos + take]);
                self.consume_inbuf(take);
                if h.buf.len() < target {
                    continue;
                }
            }
            return Poll::Ready(Ok(()));
        }
    }
}

impl AsyncRead for VisionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match this.poll_resp_skip(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let mut wrote = false;
        loop {
            match this.mode {
                ReadMode::Raw => {
                    let avail = this.inbuf.len() - this.inpos;
                    if avail > 0 {
                        let take = std::cmp::min(avail, out.remaining());
                        let start = out.filled().len();
                        out.put_slice(&this.inbuf[this.inpos..this.inpos + take]);
                        this.consume_inbuf(take);
                        this.filter_plaintext(&out.filled()[start..start + take]);
                        if this.inbuf.is_empty() && this.inbuf.capacity() > 0 {
                            this.inbuf.shrink_to_fit();
                        }
                        return Poll::Ready(Ok(()));
                    }
                    if wrote {
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut this.inner).poll_read(cx, out);
                }
                ReadMode::Initial => {
                    let avail = this.inbuf.len() - this.inpos;
                    if avail < 16 {
                        match this.poll_refill(cx) {
                            Poll::Pending => {
                                return if wrote {
                                    Poll::Ready(Ok(()))
                                } else {
                                    Poll::Pending
                                }
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(0)) => {
                                if avail > 0 {
                                    this.mode = ReadMode::Raw;
                                    continue;
                                }
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Ok(_)) => continue,
                        }
                    }
                    if this.inbuf[this.inpos..this.inpos + 16] != this.uuid[..] {
                        this.mode = ReadMode::Raw;
                        continue;
                    }
                    if this.inbuf.len() - this.inpos < 21 {
                        match this.poll_refill(cx) {
                            Poll::Pending => {
                                return if wrote {
                                    Poll::Ready(Ok(()))
                                } else {
                                    Poll::Pending
                                }
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(0)) => {
                                this.mode = ReadMode::Raw;
                                continue;
                            }
                            Poll::Ready(Ok(_)) => continue,
                        }
                    }
                    let hdr: [u8; 5] = this.inbuf[this.inpos + 16..this.inpos + 21]
                        .try_into()
                        .unwrap();
                    this.consume_inbuf(21);
                    this.current_cmd = hdr[0];
                    this.rem_content = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
                    this.rem_padding = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                    this.need_header = false;
                    this.mode = ReadMode::Framing;
                    continue;
                }
                ReadMode::Framing => {
                    if this.need_header {
                        if this.inbuf.len() - this.inpos < 5 {
                            match this.poll_refill(cx) {
                                Poll::Pending => {
                                    return if wrote {
                                        Poll::Ready(Ok(()))
                                    } else {
                                        Poll::Pending
                                    }
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                                Poll::Ready(Ok(_)) => continue,
                            }
                        }
                        let hdr: [u8; 5] =
                            this.inbuf[this.inpos..this.inpos + 5].try_into().unwrap();
                        this.consume_inbuf(5);
                        this.current_cmd = hdr[0];
                        this.rem_content = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
                        this.rem_padding = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                        this.need_header = false;
                        continue;
                    }
                    if this.rem_content > 0 {
                        let avail = this.inbuf.len() - this.inpos;
                        if avail > 0 {
                            let take = this
                                .rem_content
                                .min(avail)
                                .min(out.remaining());
                            let start = out.filled().len();
                            out.put_slice(&this.inbuf[this.inpos..this.inpos + take]);
                            this.consume_inbuf(take);
                            this.rem_content -= take;
                            this.filter_plaintext(&out.filled()[start..start + take]);
                            wrote = true;
                            if out.remaining() == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            continue;
                        }
                        let cap = this.rem_content.min(out.remaining());
                        let start = out.filled().len();
                        let n = {
                            let unfilled = out.initialize_unfilled();
                            let mut rb = ReadBuf::new(&mut unfilled[..cap]);
                            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                                Poll::Pending => {
                                    return if wrote {
                                        Poll::Ready(Ok(()))
                                    } else {
                                        Poll::Pending
                                    }
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(())) => rb.filled().len(),
                            }
                        };
                        if n == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        out.advance(n);
                        this.rem_content -= n;
                        this.filter_plaintext(&out.filled()[start..start + n]);
                        wrote = true;
                        if out.remaining() == 0 || this.rem_content == 0 {
                            if out.remaining() == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            continue;
                        }
                        continue;
                    }
                    if this.rem_padding > 0 {
                        let avail = this.inbuf.len() - this.inpos;
                        if avail > 0 {
                            let take = this.rem_padding.min(avail);
                            this.consume_inbuf(take);
                            this.rem_padding -= take;
                            continue;
                        }
                        match this.poll_refill(cx) {
                            Poll::Pending => {
                                return if wrote {
                                    Poll::Ready(Ok(()))
                                } else {
                                    Poll::Pending
                                }
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                            Poll::Ready(Ok(_)) => continue,
                        }
                    }
                    if this.current_cmd == 0 {
                        this.need_header = true;
                        continue;
                    }
                    if this.current_cmd == 2 {
                        this.inner_switch_raw_read();
                    }
                    this.mode = ReadMode::Raw;
                    continue;
                }
            }
        }
    }
}
impl VisionStream {
    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wpos < self.wpending.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.wpending[self.wpos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.wpending.clear();
                    self.wpos = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    self.wpending.clear();
                    self.wpos = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write vision frame",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.wpos += n;
                }
            }
        }
        self.wpending.clear();
        self.wpos = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_finish_raw_switch(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.pending_raw_switch {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                self.inner_switch_raw_write();
                self.pending_raw_switch = false;
                Poll::Ready(Ok(()))
            }
        }
    }

    fn build_frame(&mut self, buf: &[u8], command: u8, take: usize, append_rest: bool) -> usize {
        let content_len = take as u32;
        let seed = self.testseed;
        let mut padding_len = if content_len < seed[0] && self.tls.is_tls {
            use rand::Rng;
            let r = rand::thread_rng().gen_range(0..seed[1].max(1));
            (r + seed[2]).saturating_sub(content_len)
        } else {
            use rand::Rng;
            rand::thread_rng().gen_range(0..seed[3].max(1))
        };
        let max_pad = 8192usize.saturating_sub(21 + take) as u32;
        padding_len = padding_len.min(max_pad);
        let rest = if append_rest { buf.len() - take } else { 0 };
        let uuid_len = if self.uuid_pending { 16 } else { 0 };
        let total = uuid_len + 5 + take + padding_len as usize + rest;
        self.wpending.clear();
        self.wpending.reserve(total);
        if self.uuid_pending {
            self.wpending.extend_from_slice(&self.uuid);
            self.uuid_pending = false;
        }
        self.wpending.push(command);
        self.wpending.extend_from_slice(&(take as u16).to_be_bytes());
        self.wpending.extend_from_slice(&(padding_len as u16).to_be_bytes());
        self.wpending.extend_from_slice(&buf[..take]);
        self.wpending.resize(self.wpending.len() + padding_len as usize, 0);
        if rest > 0 {
            self.wpending.extend_from_slice(&buf[take..]);
        }
        self.wpos = 0;
        if append_rest {
            buf.len()
        } else {
            take
        }
    }
}

impl AsyncWrite for VisionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.wpending.is_empty() {
            match this.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if this.pending_raw_switch {
            match this.poll_finish_raw_switch(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if !this.write_padding {
            if this.wpending.capacity() > 0 {
                this.wpending.shrink_to_fit();
            }
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        this.filter_plaintext(buf);
        let can_switch = this.inner_can_switch();
        let mut is_complete = false;
        let mut head_len = buf.len();
        if this.tls.is_tls {
            let (end, remaining, typ) = if this.record_carry.is_empty() {
                let (end, rem, typ, tail) =
                    tls_record_end(buf, this.record_remaining, this.record_type);
                this.record_carry = buf[tail..].to_vec();
                (end, rem, typ)
            } else {
                // Previous write ended mid record-header: prepend the carried
                // bytes so parsing stays aligned across the write boundary.
                let mut combined = std::mem::take(&mut this.record_carry);
                let hdr_len = combined.len();
                combined.extend_from_slice(buf);
                let (end, rem, typ, tail) = tls_record_end(&combined, 0, 0);
                this.record_carry = combined[tail..].to_vec();
                ((end - hdr_len as i32).max(0), rem, typ)
            };
            this.record_remaining = remaining;
            this.record_type = typ;
            if end > 0 {
                is_complete = true;
                head_len = (end as usize).min(buf.len());
            }
        }
        let fallback_end =
            !this.tls.is_tls && !this.tls.is_tls12_or_above && this.tls.packets <= 1;
        let command;
        let take;
        let append_rest;
        if is_complete {
            let direct = this.tls.enable_xtls && can_switch;
            command = if direct { 2u8 } else { 1u8 };
            let mut chosen = head_len.min(0xffff);
            if direct {
                // Go crypto/tls peeks the first unread byte after a record for
                // a close_notify alert; if raw Vision data starts with 0x15 it
                // is mistaken for a TLS alert and immediately fails the
                // connection.
                if buf.len() > 1 {
                    if chosen == buf.len() {
                        chosen -= 1;
                    }
                    while chosen > 1 && chosen < buf.len() && buf[chosen] == 0x15 {
                        chosen -= 1;
                    }
                }
            }
            take = chosen;
            append_rest = false;
            this.write_padding = false;
            this.pending_raw_switch = direct;
        } else if fallback_end {
            command = 1u8;
            take = buf.len().min(0xffff);
            append_rest = true;
            this.write_padding = false;
        } else {
            command = 0u8;
            take = buf.len().min(0xffff);
            append_rest = false;
        }
        let consumed = this.build_frame(buf, command, take, append_rest);
        match this.poll_flush_pending(cx) {
            Poll::Pending => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Poll::Ready(Ok(consumed))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        match this.poll_finish_raw_switch(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        match this.poll_finish_raw_switch(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    struct TestByteStream {
        data: Vec<u8>,
        pos: usize,
    }

    impl AsyncRead for TestByteStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let n = std::cmp::min(buf.remaining(), self.data.len() - self.pos);
            if n > 0 {
                buf.put_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for TestByteStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn raw_switch_keeps_content_from_cmd2_frame() {
        let uuid = [7u8; 16];
        let mut data = Vec::new();
        data.extend_from_slice(&uuid);
        data.push(2);
        data.extend_from_slice(&5u16.to_be_bytes());
        data.extend_from_slice(&0u16.to_be_bytes());
        data.extend_from_slice(b"hello");
        data.extend_from_slice(b"raw-tail");
        let inner = Box::new(TestByteStream { data, pos: 0 });
        let mut vision = VisionStream::new_server(inner, uuid, &[]);
        let mut first = [0u8; 5];
        vision.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"hello");
        let mut tail = [0u8; 8];
        vision.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"raw-tail");
    }

    #[tokio::test]
    async fn direct_mode_releases_pending_and_inbuf_capacity() {
        use tokio::io::AsyncWriteExt;

        let uuid = [9u8; 16];
        let w_inner = Box::new(TestByteStream {
            data: Vec::new(),
            pos: 0,
        });
        let mut w_vision = VisionStream::new_server(w_inner, uuid, &[]);
        let payload = vec![0x42u8; 40000];
        for _ in 0..10 {
            w_vision.write_all(&payload).await.unwrap();
        }
        assert!(!w_vision.write_padding);
        assert_eq!(w_vision.wpending.len(), 0);
        assert_eq!(w_vision.wpending.capacity(), 0);

        let mut data = Vec::new();
        data.extend_from_slice(&uuid);
        data.push(1);
        data.extend_from_slice(&5u16.to_be_bytes());
        data.extend_from_slice(&0u16.to_be_bytes());
        data.extend_from_slice(b"hello");
        let tail = b"raw-tail-after-direct-with-enough-bytes";
        data.extend_from_slice(tail);

        let r_inner = Box::new(TestByteStream { data, pos: 0 });
        let mut r_vision = VisionStream::new_server(r_inner, uuid, &[]);
        let mut head = [0u8; 5];
        r_vision.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"hello");
        let mut tail_got = vec![0u8; tail.len()];
        r_vision.read_exact(&mut tail_got).await.unwrap();
        assert_eq!(&tail_got[..], &tail[..]);
        assert_eq!(r_vision.inbuf.len(), 0);
        assert_eq!(r_vision.inbuf.capacity(), 0);
    }

    #[test]
    fn tls_record_end_tracks_partial_records_across_writes() {
        // Application data record split across two writes.
        let rec = [0x17, 0x03, 0x03, 0x00, 0x05, b'a', b'b', b'c', b'd', b'e'];
        let (end, rem, typ, _) = tls_record_end(&rec[..7], 0, 0);
        assert_eq!(end, 0);
        assert_eq!(rem, 3);
        assert_eq!(typ, 0x17);
        let (end, rem, typ, _) = tls_record_end(&rec[7..], rem, typ);
        assert_eq!(end, 3);
        assert_eq!(rem, 0);
        assert_eq!(typ, 0x17);

        // Complete app record followed by a partial next record: switch only
        // after the first complete record and report the trailing remainder.
        let mut buf = rec.to_vec();
        buf.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x04, 0x01]);
        let (end, rem, typ, _) = tls_record_end(&buf, 0, 0);
        assert_eq!(end, rec.len() as i32);
        assert_eq!(rem, 3);
        assert_eq!(typ, 0x17);

        // Handshake record in the same write delays the direct switch.
        let mut hs = vec![0x16, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00];
        hs.extend_from_slice(&rec);
        let (end, _, _, _) = tls_record_end(&hs, 0, 0);
        assert_eq!(end, 0);
    }

    #[test]
    fn tls_record_end_partial_header_carry_keeps_alignment() {
        // First write ends mid record-header (3 of 5 bytes). The trailing bytes
        // must be carried, not dropped, or the next write desyncs permanently.
        let rec = [0x17, 0x03, 0x03, 0x00, 0x05, b'a', b'b', b'c', b'd', b'e'];
        let mut w1 = rec.to_vec();
        w1.extend_from_slice(&[0x17, 0x03, 0x03]);
        let (end, rem, _typ, tail) = tls_record_end(&w1, 0, 0);
        assert_eq!(end, rec.len() as i32);
        assert_eq!(rem, -1);
        assert_eq!(tail, rec.len());
        let carry = w1[tail..].to_vec();
        assert_eq!(carry, [0x17, 0x03, 0x03]);

        // Second write completes the header (2 bytes) plus a 4-byte body.
        let w2 = [0x00, 0x04, 0x01, 0x02, 0x03, 0x04];
        let mut combined = carry;
        let hdr_len = combined.len();
        combined.extend_from_slice(&w2);
        let (end, rem, typ, tail) = tls_record_end(&combined, 0, 0);
        assert_eq!(end - hdr_len as i32, w2.len() as i32);
        assert_eq!(rem, 0);
        assert_eq!(typ, 0x17);
        assert_eq!(tail, combined.len());
    }
}
