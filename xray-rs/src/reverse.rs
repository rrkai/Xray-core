use crate::app::{read_mux_frame_opts, App, PacketReader, PacketWriter};
use crate::net::{Address, Destination};
use crate::proto::vless::VlessClientConfig;
use crate::proxy::{BoxedStream, OutboundSpec};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

const INTERNAL_DOMAIN: &str = "reverse";
const MUX_TCP: u8 = 1;
const MUX_UDP: u8 = 2;
const STATUS_NEW: u8 = 1;
const STATUS_KEEP: u8 = 2;
const STATUS_END: u8 = 3;
const STATUS_KEEPALIVE: u8 = 4;
const OPTION_DATA: u8 = 1;
const OPTION_ERROR: u8 = 2;

fn append_addr_port(meta: &mut Vec<u8>, dest: &Destination) {
    crate::proto::vless::write_uuid_addr(meta, &dest.address, dest.port);
}

fn build_meta_frame(meta: &[u8], payload: Option<&[u8]>) -> Vec<u8> {
    let n = payload.map(|p| p.len().min(u16::MAX as usize)).unwrap_or(0);
    let extra = if payload.is_some() { 2 + n } else { 0 };
    let mut frame = Vec::with_capacity(2 + meta.len() + extra);
    frame.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    frame.extend_from_slice(meta);
    if let Some(p) = payload {
        frame.extend_from_slice(&(n as u16).to_be_bytes());
        frame.extend_from_slice(&p[..n]);
    }
    frame
}

fn build_new_frame(
    sid: u16,
    network: u8,
    target: &Destination,
    source: Option<SocketAddr>,
    local: Option<SocketAddr>,
) -> Vec<u8> {
    let mut meta = Vec::with_capacity(64);
    meta.extend_from_slice(&sid.to_be_bytes());
    meta.push(STATUS_NEW);
    meta.push(0);
    meta.push(network);
    append_addr_port(&mut meta, target);
    if let Some(src) = source {
        meta.push(MUX_TCP);
        let src_dest = Destination::new(Address::Ip(src.ip()), src.port());
        append_addr_port(&mut meta, &src_dest);
        if let Some(loc) = local {
            meta.push(MUX_TCP);
            let loc_dest = Destination::new(Address::Ip(loc.ip()), loc.port());
            append_addr_port(&mut meta, &loc_dest);
        }
    }
    build_meta_frame(&meta, None)
}

fn build_keep_frame(sid: u16, udp_target: Option<&Destination>, payload: &[u8]) -> Vec<u8> {
    let mut meta = Vec::with_capacity(32);
    meta.extend_from_slice(&sid.to_be_bytes());
    meta.push(STATUS_KEEP);
    meta.push(OPTION_DATA);
    if let Some(target) = udp_target {
        meta.push(MUX_UDP);
        append_addr_port(&mut meta, target);
    }
    build_meta_frame(&meta, Some(payload))
}

fn build_end_frame(sid: u16, error: bool) -> Vec<u8> {
    let mut meta = Vec::with_capacity(4);
    meta.extend_from_slice(&sid.to_be_bytes());
    meta.push(STATUS_END);
    meta.push(if error { OPTION_ERROR } else { 0 });
    build_meta_frame(&meta, None)
}

fn encode_control(state: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    if state != 0 {
        out.push(0x08);
        out.push(state as u8);
    }
    let rnd = uuid::Uuid::new_v4();
    let bytes = rnd.as_bytes();
    out.extend_from_slice(&[0x9a, 0x06, bytes.len() as u8]);
    out.extend_from_slice(bytes);
    out
}

fn alloc_session_id(next: &AtomicU16, sessions: &HashMap<u16, PortalSession>) -> Option<u16> {
    for _ in 0..u16::MAX {
        let id = next.fetch_add(1, Ordering::Relaxed);
        if id != 0 && !sessions.contains_key(&id) {
            return Some(id);
        }
    }
    None
}

fn decrement_active(active: &AtomicUsize) {
    let _ = active.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
        if v > 0 {
            Some(v - 1)
        } else {
            None
        }
    });
}

fn dest_to_sockaddr(dest: &Destination) -> Option<SocketAddr> {
    match &dest.address {
        Address::Ip(ip) => Some(SocketAddr::new(*ip, dest.port)),
        Address::Domain(_) => None,
    }
}

enum PortalDown {
    Data(Vec<u8>),
    End,
}

struct PortalSession {
    down: mpsc::UnboundedSender<PortalDown>,
}

pub struct PortalMuxWorker {
    closed: Arc<AtomicBool>,
    closed_tx: tokio::sync::watch::Sender<bool>,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    sessions: Arc<Mutex<HashMap<u16, PortalSession>>>,
    next: Arc<AtomicU16>,
}

impl PortalMuxWorker {
    pub fn spawn(stream: BoxedStream) -> Arc<Self> {
        let (mut cr, mut cw) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (closed_tx, _) = tokio::sync::watch::channel(false);
        let closed = Arc::new(AtomicBool::new(false));
        let sessions: Arc<Mutex<HashMap<u16, PortalSession>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let next = Arc::new(AtomicU16::new(0));
        let worker = Arc::new(Self {
            closed: closed.clone(),
            closed_tx: closed_tx.clone(),
            tx: tx.clone(),
            sessions: sessions.clone(),
            next,
        });

        let sessions_r = sessions.clone();
        let closed_r = closed.clone();
        let closed_tx_r = closed_tx.clone();
        let reader_task = tokio::spawn(async move {
            loop {
                match read_mux_frame_opts(&mut cr, false).await {
                    None => break,
                    Some(Err(e)) => {
                        crate::log_debug!("reverse portal mux read error: {}", e);
                        break;
                    }
                    Some(Ok(frame)) => match frame.status {
                        STATUS_KEEP => {
                            if !frame.payload.is_empty() {
                                let down = sessions_r
                                    .lock()
                                    .unwrap()
                                    .get(&frame.session_id)
                                    .map(|s| s.down.clone());
                                if let Some(down) = down {
                                    let _ = down.send(PortalDown::Data(frame.payload));
                                }
                            }
                        }
                        STATUS_END => {
                            let removed = sessions_r
                                .lock()
                                .unwrap()
                                .remove(&frame.session_id);
                            if let Some(sess) = removed {
                                let _ = sess.down.send(PortalDown::End);
                            }
                        }
                        STATUS_NEW | STATUS_KEEPALIVE => {
                            // Unexpected New / keepalive payload is ignored.
                        }
                        other => {
                            crate::log_debug!("reverse portal unknown mux status {}", other);
                        }
                    },
                }
            }
            closed_r.store(true, Ordering::SeqCst);
            {
                let mut map = sessions_r.lock().unwrap();
                for (_, sess) in map.drain() {
                    let _ = sess.down.send(PortalDown::End);
                }
            }
            let _ = closed_tx_r.send(true);
        });
        let reader_abort = reader_task.abort_handle();

        let closed_w = closed.clone();
        let closed_tx_w = closed_tx;
        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if cw.write_all(&frame).await.is_err() {
                    break;
                }
            }
            let _ = cw.shutdown().await;
            if !closed_w.load(Ordering::SeqCst) {
                closed_w.store(true, Ordering::SeqCst);
                let _ = closed_tx_w.send(true);
                reader_abort.abort();
            }
        });
        worker
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn session_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    pub async fn wait_closed(&self) {
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        let mut rx = self.closed_tx.subscribe();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }

    fn send_frame(&self, frame: Vec<u8>) -> Result<(), String> {
        if self.is_closed() {
            return Err("reverse portal connection closed".to_string());
        }
        self.tx
            .send(frame)
            .map_err(|_| "reverse portal connection closed".to_string())
    }

    pub fn start_control(self: &Arc<Self>) {
        if self.is_closed() {
            return;
        }
        let (down, _down_rx) = mpsc::unbounded_channel::<PortalDown>();
        let sid = {
            let mut map = self.sessions.lock().unwrap();
            let Some(sid) = alloc_session_id(&self.next, &map) else {
                return;
            };
            map.insert(sid, PortalSession { down });
            sid
        };
        let target = Destination::domain(INTERNAL_DOMAIN, 0);
        let frame = build_new_frame(sid, MUX_UDP, &target, None, None);
        if self.send_frame(frame).is_err() {
            return;
        }
        let tx = self.tx.clone();
        let closed = self.closed.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                interval.tick().await;
                if closed.load(Ordering::SeqCst) {
                    break;
                }
                let payload = encode_control(0);
                let frame = build_keep_frame(sid, None, &payload);
                if tx.send(frame).is_err() {
                    break;
                }
            }
        });
    }

    pub fn open_tcp(
        &self,
        target: &Destination,
        src: SocketAddr,
        local: SocketAddr,
    ) -> Result<BoxedStream, String> {
        if self.is_closed() {
            return Err("reverse portal connection closed".to_string());
        }
        let (down, down_rx) = mpsc::unbounded_channel::<PortalDown>();
        let sid = {
            let mut map = self.sessions.lock().unwrap();
            let Some(sid) = alloc_session_id(&self.next, &map) else {
                return Err("reverse portal session id space exhausted".to_string());
            };
            map.insert(sid, PortalSession { down });
            sid
        };
        let frame = build_new_frame(sid, MUX_TCP, target, Some(src), Some(local));
        if let Err(e) = self.send_frame(frame) {
            self.sessions.lock().unwrap().remove(&sid);
            return Err(e);
        }
        let guard = Arc::new(PortalSessionGuard {
            sid,
            tx: self.tx.clone(),
            sessions: self.sessions.clone(),
            udp_target: None,
            finished: AtomicBool::new(false),
        });
        Ok(Box::new(PortalSessionStream {
            down_rx,
            pending: Vec::new(),
            pos: 0,
            eof: false,
            guard,
        }))
    }

    pub fn open_udp(
        &self,
        target: &Destination,
        src: SocketAddr,
        local: SocketAddr,
    ) -> Result<(Box<dyn PacketReader>, Box<dyn PacketWriter>), String> {
        if self.is_closed() {
            return Err("reverse portal connection closed".to_string());
        }
        let (down, down_rx) = mpsc::unbounded_channel::<PortalDown>();
        let sid = {
            let mut map = self.sessions.lock().unwrap();
            let Some(sid) = alloc_session_id(&self.next, &map) else {
                return Err("reverse portal session id space exhausted".to_string());
            };
            map.insert(sid, PortalSession { down });
            sid
        };
        let frame = build_new_frame(sid, MUX_UDP, target, Some(src), Some(local));
        if let Err(e) = self.send_frame(frame) {
            self.sessions.lock().unwrap().remove(&sid);
            return Err(e);
        }
        let guard = Arc::new(PortalSessionGuard {
            sid,
            tx: self.tx.clone(),
            sessions: self.sessions.clone(),
            udp_target: Some(target.clone()),
            finished: AtomicBool::new(false),
        });
        Ok((
            Box::new(PortalPacketReader {
                down_rx,
                _guard: guard.clone(),
            }),
            Box::new(PortalPacketWriter { guard }),
        ))
    }
}

struct PortalSessionGuard {
    sid: u16,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    sessions: Arc<Mutex<HashMap<u16, PortalSession>>>,
    udp_target: Option<Destination>,
    finished: AtomicBool,
}

impl PortalSessionGuard {
    fn send_data(&self, payload: &[u8]) -> Result<(), String> {
        if self.finished.load(Ordering::SeqCst) {
            return Err("reverse session closed".to_string());
        }
        let frame = build_keep_frame(self.sid, self.udp_target.as_ref(), payload);
        self.tx
            .send(frame)
            .map_err(|_| "reverse portal connection closed".to_string())
    }

    fn finish(&self, send_end: bool, error: bool) {
        if self.finished.swap(true, Ordering::SeqCst) {
            return;
        }
        let removed = self.sessions.lock().unwrap().remove(&self.sid).is_some();
        if removed && send_end {
            let _ = self.tx.send(build_end_frame(self.sid, error));
        }
    }
}

impl Drop for PortalSessionGuard {
    fn drop(&mut self) {
        self.finish(true, false);
    }
}

struct PortalSessionStream {
    down_rx: mpsc::UnboundedReceiver<PortalDown>,
    pending: Vec<u8>,
    pos: usize,
    eof: bool,
    guard: Arc<PortalSessionGuard>,
}

impl AsyncRead for PortalSessionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.pos < this.pending.len() {
                let n = (this.pending.len() - this.pos).min(buf.remaining());
                if n == 0 {
                    return Poll::Ready(Ok(()));
                }
                buf.put_slice(&this.pending[this.pos..this.pos + n]);
                this.pos += n;
                if this.pos >= this.pending.len() {
                    this.pending.clear();
                    this.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.down_rx.poll_recv(cx) {
                Poll::Ready(Some(PortalDown::Data(data))) => {
                    if data.is_empty() {
                        continue;
                    }
                    this.pending = data;
                    this.pos = 0;
                }
                Poll::Ready(Some(PortalDown::End)) | Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for PortalSessionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(u16::MAX as usize);
        match this.guard.send_data(&buf[..n]) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(e) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.guard.finish(true, false);
        Poll::Ready(Ok(()))
    }
}

struct PortalPacketReader {
    down_rx: mpsc::UnboundedReceiver<PortalDown>,
    _guard: Arc<PortalSessionGuard>,
}

impl PacketReader for PortalPacketReader {
    fn read_packet<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = io::Result<Option<Vec<u8>>>> + Send + 'a>> {
        Box::pin(async move {
            match self.down_rx.recv().await {
                Some(PortalDown::Data(data)) => Ok(Some(data)),
                Some(PortalDown::End) | None => Ok(None),
            }
        })
    }
}

struct PortalPacketWriter {
    guard: Arc<PortalSessionGuard>,
}

impl PacketWriter for PortalPacketWriter {
    fn write_packet<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.guard
                .send_data(data)
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
        })
    }
}

pub struct ReversePortal {
    pub tag: String,
    workers: Mutex<Vec<Arc<PortalMuxWorker>>>,
}

impl ReversePortal {
    pub fn new(tag: String) -> Arc<Self> {
        Arc::new(Self {
            tag,
            workers: Mutex::new(Vec::new()),
        })
    }

    pub fn add_worker(&self, worker: Arc<PortalMuxWorker>) {
        self.workers.lock().unwrap().push(worker);
    }

    pub fn remove_worker(&self, worker: &Arc<PortalMuxWorker>) {
        self.workers
            .lock()
            .unwrap()
            .retain(|w| !Arc::ptr_eq(w, worker));
    }

    fn pick_worker(&self) -> Result<Arc<PortalMuxWorker>, String> {
        let mut workers = self.workers.lock().unwrap();
        workers.retain(|w| !w.is_closed());
        let mut best: Option<(usize, Arc<PortalMuxWorker>)> = None;
        for w in workers.iter() {
            let count = w.session_count();
            if best.as_ref().map(|(c, _)| count < *c).unwrap_or(true) {
                best = Some((count, w.clone()));
            }
        }
        best.map(|(_, w)| w)
            .ok_or_else(|| format!("no reverse portal connection available for {}", self.tag))
    }

    pub fn open_tcp(
        &self,
        target: &Destination,
        src: SocketAddr,
        local: SocketAddr,
    ) -> Result<BoxedStream, String> {
        let worker = self.pick_worker()?;
        worker.open_tcp(target, src, local)
    }

    pub fn open_udp(
        &self,
        target: &Destination,
        src: SocketAddr,
        local: SocketAddr,
    ) -> Result<(Box<dyn PacketReader>, Box<dyn PacketWriter>), String> {
        let worker = self.pick_worker()?;
        worker.open_udp(target, src, local)
    }
}

#[derive(Clone)]
struct BridgeWorker {
    closed: Arc<AtomicBool>,
    connected: Arc<AtomicBool>,
    active_sessions: Arc<AtomicUsize>,
}

impl BridgeWorker {
    fn new() -> Self {
        Self {
            closed: Arc::new(AtomicBool::new(false)),
            connected: Arc::new(AtomicBool::new(false)),
            active_sessions: Arc::new(AtomicUsize::new(0)),
        }
    }
}

pub fn spawn_bridge(
    app: Arc<App>,
    tag: String,
    cfg: VlessClientConfig,
    outbound: Arc<OutboundSpec>,
) -> tokio::task::JoinHandle<()> {
    let workers: Arc<Mutex<Vec<BridgeWorker>>> = Arc::new(Mutex::new(Vec::new()));
    let cancel = crate::proxy::ConnectionCancel::new();
    tokio::spawn(async move {
        let _cancel_on_drop = CancelOnDrop(cancel.clone());
        loop {
            {
                let mut list = workers.lock().unwrap();
                list.retain(|w| !w.closed.load(Ordering::SeqCst));
                let connected: Vec<BridgeWorker> = list
                    .iter()
                    .filter(|w| w.connected.load(Ordering::SeqCst))
                    .cloned()
                    .collect();
                let pending = list
                    .iter()
                    .filter(|w| !w.connected.load(Ordering::SeqCst))
                    .count();
                let total_sessions: usize = connected
                    .iter()
                    .map(|w| w.active_sessions.load(Ordering::Relaxed))
                    .sum();
                let conn_count = connected.len();
                if pending == 0
                    && (conn_count == 0 || total_sessions / conn_count > 16)
                {
                    let worker = BridgeWorker::new();
                    list.push(worker.clone());
                    drop(list);
                    spawn_bridge_worker_task(
                        app.clone(),
                        tag.clone(),
                        cfg.clone(),
                        outbound.clone(),
                        worker,
                        cancel.clone(),
                    );
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
}

struct CancelOnDrop(Arc<crate::proxy::ConnectionCancel>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

fn spawn_bridge_worker_task(
    app: Arc<App>,
    tag: String,
    cfg: VlessClientConfig,
    outbound: Arc<OutboundSpec>,
    worker: BridgeWorker,
    cancel: Arc<crate::proxy::ConnectionCancel>,
) {
    tokio::spawn(async move {
        let env = crate::outbound::DialEnv::from_outbound(&outbound, Some(&app), 0);
        let base = match tokio::time::timeout(
            Duration::from_secs(20),
            crate::outbound::connect_server(&cfg.server, &outbound.stream, &env),
        )
        .await
        {
            Ok(Ok(base)) => base,
            Ok(Err(e)) => {
                crate::log_debug!("reverse bridge {} connect failed: {}", tag, e);
                worker.closed.store(true, Ordering::SeqCst);
                return;
            }
            Err(_) => {
                crate::log_debug!("reverse bridge {} connect timed out", tag);
                worker.closed.store(true, Ordering::SeqCst);
                return;
            }
        };
        let stream = match tokio::time::timeout(
            Duration::from_secs(20),
            crate::proto::vless::dial_reverse(base, &cfg),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                crate::log_debug!("reverse bridge {} handshake failed: {}", tag, e);
                worker.closed.store(true, Ordering::SeqCst);
                return;
            }
            Err(_) => {
                crate::log_debug!("reverse bridge {} handshake timed out", tag);
                worker.closed.store(true, Ordering::SeqCst);
                return;
            }
        };
        worker.connected.store(true, Ordering::SeqCst);
        run_bridge_mux(app, tag, cfg.email, stream, worker.clone(), cancel).await;
        worker.connected.store(false, Ordering::SeqCst);
        worker.closed.store(true, Ordering::SeqCst);
    });
}

struct BridgeSession {
    up: Option<mpsc::UnboundedSender<Vec<u8>>>,
    is_user: bool,
}

async fn run_bridge_mux(
    app: Arc<App>,
    tag: String,
    email: String,
    stream: BoxedStream,
    worker: BridgeWorker,
    cancel: Arc<crate::proxy::ConnectionCancel>,
) {
    let (mut cr, mut cw) = tokio::io::split(stream);
    let (frame_tx, mut frame_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = frame_rx.recv().await {
            if cw.write_all(&frame).await.is_err() {
                break;
            }
        }
        let _ = cw.shutdown().await;
    });

    let sessions: Arc<Mutex<HashMap<u16, BridgeSession>>> =
        Arc::new(Mutex::new(HashMap::new()));

    loop {
        let item = tokio::select! {
            _ = cancel.cancelled() => None,
            item = read_mux_frame_opts(&mut cr, true) => item,
        };
        let Some(item) = item else {
            break;
        };
        let frame = match item {
            Ok(frame) => frame,
            Err(e) => {
                crate::log_debug!("reverse bridge mux read error: {}", e);
                break;
            }
        };
        let sid = frame.session_id;
        match frame.status {
            STATUS_NEW => {
                let Some(target) = frame.target.clone() else {
                    crate::log_debug!("reverse bridge new session without target");
                    continue;
                };
                if matches!(&target.address, Address::Domain(d) if d == INTERNAL_DOMAIN) {
                    sessions.lock().unwrap().insert(
                        sid,
                        BridgeSession {
                            up: None,
                            is_user: false,
                        },
                    );
                    continue;
                }
                if let Some(old) = sessions.lock().unwrap().remove(&sid) {
                    if old.is_user {
                        decrement_active(&worker.active_sessions);
                    }
                }
                let (up_tx, up_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                if !frame.payload.is_empty() {
                    let _ = up_tx.send(frame.payload.clone());
                }
                sessions.lock().unwrap().insert(
                    sid,
                    BridgeSession {
                        up: Some(up_tx),
                        is_user: true,
                    },
                );
                worker.active_sessions.fetch_add(1, Ordering::SeqCst);

                let src = frame
                    .source
                    .as_ref()
                    .and_then(dest_to_sockaddr)
                    .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
                let local = frame
                    .local
                    .as_ref()
                    .and_then(dest_to_sockaddr)
                    .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
                let user = if email.is_empty() {
                    None
                } else {
                    Some(email.clone())
                };
                let network = frame.network;
                if network == MUX_TCP {
                    let guard = Arc::new(BridgeSessionGuard {
                        sid,
                        tx: frame_tx.clone(),
                        sessions: sessions.clone(),
                        active: worker.active_sessions.clone(),
                        udp_target: None,
                        finished: AtomicBool::new(false),
                    });
                    let stream = BridgeTcpStream {
                        down_rx: up_rx,
                        pending: Vec::new(),
                        pos: 0,
                        eof: false,
                        guard,
                    };
                    let app2 = app.clone();
                    let tag2 = tag.clone();
                    tokio::spawn(async move {
                        app2.handle_tcp(
                            &tag2,
                            "vless-reverse",
                            user,
                            src,
                            local,
                            0,
                            target,
                            Box::new(stream),
                            Vec::new(),
                        )
                        .await;
                    });
                } else if network == MUX_UDP {
                    let guard = Arc::new(BridgeSessionGuard {
                        sid,
                        tx: frame_tx.clone(),
                        sessions: sessions.clone(),
                        active: worker.active_sessions.clone(),
                        udp_target: Some(target.clone()),
                        finished: AtomicBool::new(false),
                    });
                    let reader = BridgePacketReader {
                        down_rx: up_rx,
                        _guard: guard.clone(),
                    };
                    let writer = BridgePacketWriter { guard };
                    let app2 = app.clone();
                    let tag2 = tag.clone();
                    tokio::spawn(async move {
                        let mut reader = reader;
                        let mut writer = writer;
                        if let Err(e) = app2
                            .handle_udp_packets(
                                &tag2,
                                "vless-reverse",
                                user,
                                src,
                                local,
                                0,
                                target,
                                &mut reader,
                                &mut writer,
                            )
                            .await
                        {
                            crate::log_debug!("reverse bridge udp session ended: {}", e);
                        }
                    });
                } else {
                    crate::log_debug!("reverse bridge unknown session network {}", network);
                    let removed = sessions.lock().unwrap().remove(&sid);
                    if let Some(entry) = removed {
                        if entry.is_user {
                            decrement_active(&worker.active_sessions);
                        }
                    }
                }
            }
            STATUS_KEEP => {
                if !frame.payload.is_empty() {
                    let up = sessions
                        .lock()
                        .unwrap()
                        .get(&sid)
                        .and_then(|s| s.up.clone());
                    if let Some(up) = up {
                        let _ = up.send(frame.payload);
                    }
                }
            }
            STATUS_END => {
                let removed = sessions.lock().unwrap().remove(&sid);
                if let Some(entry) = removed {
                    if entry.is_user {
                        decrement_active(&worker.active_sessions);
                    }
                }
            }
            STATUS_KEEPALIVE => {}
            other => {
                crate::log_debug!("reverse bridge unknown mux status {}", other);
            }
        }
    }

    worker.active_sessions.store(0, Ordering::SeqCst);
    sessions.lock().unwrap().clear();
    worker.closed.store(true, Ordering::SeqCst);
    worker.connected.store(false, Ordering::SeqCst);
    drop(frame_tx);
    let _ = writer_task;
}

struct BridgeSessionGuard {
    sid: u16,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    sessions: Arc<Mutex<HashMap<u16, BridgeSession>>>,
    active: Arc<AtomicUsize>,
    udp_target: Option<Destination>,
    finished: AtomicBool,
}

impl BridgeSessionGuard {
    fn send_data(&self, payload: &[u8]) -> Result<(), String> {
        if self.finished.load(Ordering::SeqCst) {
            return Err("reverse session closed".to_string());
        }
        let frame = build_keep_frame(self.sid, self.udp_target.as_ref(), payload);
        self.tx
            .send(frame)
            .map_err(|_| "reverse mux connection closed".to_string())
    }

    fn finish(&self, send_end: bool, error: bool) {
        if self.finished.swap(true, Ordering::SeqCst) {
            return;
        }
        let removed = self.sessions.lock().unwrap().remove(&self.sid);
        if let Some(entry) = removed {
            if entry.is_user {
                decrement_active(&self.active);
            }
            if send_end {
                let _ = self.tx.send(build_end_frame(self.sid, error));
            }
        }
    }
}

impl Drop for BridgeSessionGuard {
    fn drop(&mut self) {
        self.finish(true, false);
    }
}

struct BridgeTcpStream {
    down_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    pending: Vec<u8>,
    pos: usize,
    eof: bool,
    guard: Arc<BridgeSessionGuard>,
}

impl AsyncRead for BridgeTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.pos < this.pending.len() {
                let n = (this.pending.len() - this.pos).min(buf.remaining());
                if n == 0 {
                    return Poll::Ready(Ok(()));
                }
                buf.put_slice(&this.pending[this.pos..this.pos + n]);
                this.pos += n;
                if this.pos >= this.pending.len() {
                    this.pending.clear();
                    this.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.down_rx.poll_recv(cx) {
                Poll::Ready(Some(data)) => {
                    if data.is_empty() {
                        continue;
                    }
                    this.pending = data;
                    this.pos = 0;
                }
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for BridgeTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(u16::MAX as usize);
        match this.guard.send_data(&buf[..n]) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(e) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.guard.finish(true, false);
        Poll::Ready(Ok(()))
    }
}

struct BridgePacketReader {
    down_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    _guard: Arc<BridgeSessionGuard>,
}

impl PacketReader for BridgePacketReader {
    fn read_packet<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = io::Result<Option<Vec<u8>>>> + Send + 'a>> {
        Box::pin(async move { Ok(self.down_rx.recv().await) })
    }
}

struct BridgePacketWriter {
    guard: Arc<BridgeSessionGuard>,
}

impl PacketWriter for BridgePacketWriter {
    fn write_packet<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.guard
                .send_data(data)
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
        })
    }
}
