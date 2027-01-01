use crate::app::{App, MuxFrame, PacketReader, PacketWriter};
use crate::net::Destination;
use crate::proxy::{BoxedStream, OutboundProtocol, OutboundSpec};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

const MAX_CONNECTIONS_PER_WORKER: u32 = 128;
const TCP_CHUNK: usize = 32 * 1024;

fn supports_mux(outbound: &OutboundSpec) -> bool {
    match &outbound.protocol {
        OutboundProtocol::Vless(cfg) => cfg.reverse.is_none(),
        OutboundProtocol::Vmess(_) => true,
        _ => false,
    }
}

pub fn tcp_enabled(outbound: &OutboundSpec) -> bool {
    let Some(m) = &outbound.mux else {
        return false;
    };
    supports_mux(outbound) && m.enabled && m.concurrency >= 0
}

pub enum UdpMuxDecision {
    Direct,
    Reject443,
    Mux { separate: bool, max_concurrency: usize },
}

pub fn udp_decision(outbound: &OutboundSpec, target: &Destination) -> UdpMuxDecision {
    let Some(m) = &outbound.mux else {
        return UdpMuxDecision::Direct;
    };
    if !m.enabled || !supports_mux(outbound) {
        return UdpMuxDecision::Direct;
    }
    if target.port == 443 {
        match m.xudp_proxy_udp443.as_str() {
            "reject" => return UdpMuxDecision::Reject443,
            "skip" => return UdpMuxDecision::Direct,
            _ => {}
        }
    }
    if m.xudp_concurrency < 0 {
        return UdpMuxDecision::Direct;
    }
    if m.xudp_concurrency > 0 {
        return UdpMuxDecision::Mux {
            separate: true,
            max_concurrency: m.xudp_concurrency as usize,
        };
    }
    if m.concurrency < 0 {
        return UdpMuxDecision::Direct;
    }
    let conc = if m.concurrency == 0 { 8 } else { m.concurrency };
    UdpMuxDecision::Mux {
        separate: false,
        max_concurrency: conc as usize,
    }
}

enum SessionEvent {
    Data(Vec<u8>),
    Closed,
}

struct WorkerState {
    active: HashMap<u16, mpsc::UnboundedSender<SessionEvent>>,
    total: u32,
    next_id: u16,
}

struct MuxWorker {
    frame_tx: mpsc::UnboundedSender<Vec<u8>>,
    state: Arc<Mutex<WorkerState>>,
    closed: Arc<AtomicBool>,
    max_concurrency: usize,
}

fn build_new_frame(session_id: u16, network: u8, target: &Destination) -> Vec<u8> {
    let mut meta = Vec::with_capacity(32);
    meta.extend_from_slice(&session_id.to_be_bytes());
    meta.push(1u8); // New
    meta.push(0u8); // no data option
    meta.push(network);
    crate::proto::vless::write_uuid_addr(&mut meta, &target.address, target.port);
    let mut frame = Vec::with_capacity(2 + meta.len());
    frame.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    frame.extend_from_slice(&meta);
    frame
}

fn build_data_frame(session_id: u16, payload: &[u8]) -> Vec<u8> {
    let n = payload.len().min(u16::MAX as usize);
    let mut frame = Vec::with_capacity(2 + 4 + 2 + n);
    frame.extend_from_slice(&(4u16).to_be_bytes());
    frame.extend_from_slice(&session_id.to_be_bytes());
    frame.push(2u8); // Keep
    frame.push(1u8); // OptionData
    frame.extend_from_slice(&(n as u16).to_be_bytes());
    frame.extend_from_slice(&payload[..n]);
    frame
}

fn build_close_frame(session_id: u16, err: bool) -> Vec<u8> {
    let mut frame = Vec::with_capacity(6);
    frame.extend_from_slice(&4u16.to_be_bytes());
    frame.extend_from_slice(&session_id.to_be_bytes());
    frame.push(3u8); // End
    frame.push(if err { 2u8 } else { 0u8 });
    frame
}

async fn writer_loop(
    mut cw: tokio::io::WriteHalf<BoxedStream>,
    mut frame_rx: mpsc::UnboundedReceiver<Vec<u8>>,
) {
    while let Some(frame) = frame_rx.recv().await {
        if cw.write_all(&frame).await.is_err() {
            break;
        }
    }
    let _ = cw.shutdown().await;
}

async fn reader_loop(
    mut cr: tokio::io::ReadHalf<BoxedStream>,
    state: Arc<Mutex<WorkerState>>,
    closed: Arc<AtomicBool>,
) {
    loop {
        let Some(item) = crate::app::read_mux_frame(&mut cr).await else {
            break;
        };
        let Ok(frame) = item else {
            break;
        };
        let MuxFrame {
            session_id,
            status,
            payload,
            ..
        } = frame;
        match status {
            2 => {
                if payload.is_empty() {
                    continue;
                }
                let tx = {
                    let st = state.lock().unwrap();
                    st.active.get(&session_id).cloned()
                };
                if let Some(tx) = tx {
                    let _ = tx.send(SessionEvent::Data(payload));
                }
            }
            3 => {
                let tx = {
                    let mut st = state.lock().unwrap();
                    st.active.remove(&session_id)
                };
                if let Some(tx) = tx {
                    let _ = tx.send(SessionEvent::Closed);
                }
            }
            _ => {}
        }
    }
    closed.store(true, Ordering::Relaxed);
    let drained: Vec<_> = {
        let mut st = state.lock().unwrap();
        st.active.drain().map(|(_, tx)| tx).collect()
    };
    for tx in drained {
        let _ = tx.send(SessionEvent::Closed);
    }
}

impl MuxWorker {
    fn spawn(conn: BoxedStream, max_concurrency: usize) -> Arc<Self> {
        let (cr, cw) = tokio::io::split(conn);
        let (frame_tx, frame_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let closed = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(WorkerState {
            active: HashMap::new(),
            total: 0,
            next_id: 0,
        }));
        tokio::spawn(writer_loop(cw, frame_rx));
        {
            let state_r = state.clone();
            let closed_r = closed.clone();
            tokio::spawn(reader_loop(cr, state_r, closed_r));
        }
        Arc::new(Self {
            frame_tx,
            state,
            closed,
            max_concurrency,
        })
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    fn is_full(&self) -> bool {
        if self.is_closed() {
            return true;
        }
        let st = self.state.lock().unwrap();
        if st.total >= MAX_CONNECTIONS_PER_WORKER {
            return true;
        }
        self.max_concurrency > 0 && st.active.len() >= self.max_concurrency
    }

    fn should_retire(&self) -> bool {
        if self.is_closed() {
            return true;
        }
        let st = self.state.lock().unwrap();
        let full = st.total >= MAX_CONNECTIONS_PER_WORKER
            || (self.max_concurrency > 0 && st.active.len() >= self.max_concurrency);
        full && st.active.is_empty()
    }

    fn allocate(
        &self,
        network: u8,
        target: &Destination,
    ) -> Option<(u16, mpsc::UnboundedReceiver<SessionEvent>)> {
        if self.is_closed() {
            return None;
        }
        let mut st = self.state.lock().unwrap();
        if st.total >= MAX_CONNECTIONS_PER_WORKER {
            return None;
        }
        if self.max_concurrency > 0 && st.active.len() >= self.max_concurrency {
            return None;
        }
        let mut id = st.next_id.wrapping_add(1);
        if id == 0 {
            id = 1;
        }
        let start = id;
        while st.active.contains_key(&id) {
            id = id.wrapping_add(1);
            if id == 0 {
                id = 1;
            }
            if id == start {
                return None;
            }
        }
        st.next_id = id;
        st.total += 1;
        let (tx, rx) = mpsc::unbounded_channel();
        st.active.insert(id, tx);
        drop(st);
        let frame = build_new_frame(id, network, target);
        if self.frame_tx.send(frame).is_err() {
            self.closed.store(true, Ordering::Relaxed);
            self.remove_session(id);
            return None;
        }
        Some((id, rx))
    }

    fn remove_session(&self, id: u16) {
        let mut st = self.state.lock().unwrap();
        st.active.remove(&id);
    }
}

fn send_close(worker: &Arc<MuxWorker>, id: u16, err: bool) {
    let _ = worker.frame_tx.send(build_close_frame(id, err));
    worker.remove_session(id);
}

struct MuxManager {
    max_concurrency: usize,
    workers: Mutex<Vec<Arc<MuxWorker>>>,
}

impl MuxManager {
    fn new(max_concurrency: usize) -> Self {
        Self {
            max_concurrency,
            workers: Mutex::new(Vec::new()),
        }
    }

    async fn pick_worker(
        &self,
        app: &Arc<App>,
        outbound: &Arc<OutboundSpec>,
    ) -> Result<Arc<MuxWorker>, String> {
        {
            let mut ws = self.workers.lock().unwrap();
            ws.retain(|w| !w.should_retire());
            if let Some(w) = ws.iter().find(|w| !w.is_full()) {
                return Ok(w.clone());
            }
        }
        let conn = crate::outbound::create_mux_connection(app, outbound).await?;
        let worker = MuxWorker::spawn(conn, self.max_concurrency);
        let mut ws = self.workers.lock().unwrap();
        ws.retain(|w| !w.should_retire());
        ws.push(worker.clone());
        Ok(worker)
    }

    async fn allocate(
        &self,
        app: &Arc<App>,
        outbound: &Arc<OutboundSpec>,
        network: u8,
        target: &Destination,
    ) -> Result<(Arc<MuxWorker>, u16, mpsc::UnboundedReceiver<SessionEvent>), String> {
        let mut last_err = "unable to find an available mux client".to_string();
        for _ in 0..4 {
            let worker = match self.pick_worker(app, outbound).await {
                Ok(w) => w,
                Err(e) => {
                    last_err = e;
                    continue;
                }
            };
            if let Some((id, rx)) = worker.allocate(network, target) {
                return Ok((worker, id, rx));
            }
        }
        Err(last_err)
    }
}

static MUX_MANAGERS: OnceLock<Mutex<HashMap<String, Arc<MuxManager>>>> = OnceLock::new();

fn manager_for(
    outbound: &OutboundSpec,
    separate: bool,
    max_concurrency: usize,
) -> Arc<MuxManager> {
    let key = format!("{}|{}|{:?}", outbound.tag, separate, outbound);
    let map = MUX_MANAGERS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap();
    if guard.len() > 128 {
        guard.retain(|_, m| Arc::strong_count(m) > 1);
    }
    guard
        .entry(key)
        .or_insert_with(|| Arc::new(MuxManager::new(max_concurrency)))
        .clone()
}

pub struct MuxTcpStream {
    worker: Arc<MuxWorker>,
    session_id: u16,
    rx: mpsc::UnboundedReceiver<SessionEvent>,
    cur: Vec<u8>,
    pos: usize,
    closed: bool,
    sent_close: bool,
}

impl MuxTcpStream {
    fn new(
        worker: Arc<MuxWorker>,
        session_id: u16,
        rx: mpsc::UnboundedReceiver<SessionEvent>,
    ) -> Self {
        Self {
            worker,
            session_id,
            rx,
            cur: Vec::new(),
            pos: 0,
            closed: false,
            sent_close: false,
        }
    }
}

impl Drop for MuxTcpStream {
    fn drop(&mut self) {
        if !self.sent_close {
            self.sent_close = true;
            send_close(&self.worker, self.session_id, false);
        }
    }
}

impl AsyncRead for MuxTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.pos < self.cur.len() {
                let n = std::cmp::min(buf.remaining(), self.cur.len() - self.pos);
                if n == 0 {
                    return Poll::Ready(Ok(()));
                }
                buf.put_slice(&self.cur[self.pos..self.pos + n]);
                self.pos += n;
                if self.pos >= self.cur.len() {
                    self.cur.clear();
                    self.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.closed {
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.closed = true;
                    continue;
                }
                Poll::Ready(Some(SessionEvent::Closed)) => {
                    self.closed = true;
                    continue;
                }
                Poll::Ready(Some(SessionEvent::Data(data))) => {
                    if data.is_empty() {
                        continue;
                    }
                    self.cur = data;
                    self.pos = 0;
                }
            }
        }
    }
}

impl AsyncWrite for MuxTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.worker.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux connection closed",
            )));
        }
        let n = buf.len().min(TCP_CHUNK);
        let frame = build_data_frame(self.session_id, &buf[..n]);
        if self.worker.frame_tx.send(frame).is_err() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux connection writer stopped",
            )));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.sent_close {
            self.sent_close = true;
            send_close(&self.worker, self.session_id, false);
        }
        Poll::Ready(Ok(()))
    }
}

struct UdpControl {
    worker: Arc<MuxWorker>,
    session_id: u16,
    closed: AtomicBool,
}

impl UdpControl {
    fn close(&self) {
        if !self.closed.swap(true, Ordering::Relaxed) {
            send_close(&self.worker, self.session_id, false);
        }
    }
}

impl Drop for UdpControl {
    fn drop(&mut self) {
        self.close();
    }
}

pub struct MuxUdpReader {
    ctrl: Arc<UdpControl>,
    rx: mpsc::UnboundedReceiver<SessionEvent>,
    done: bool,
}

impl MuxUdpReader {
    async fn read_next(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self.done {
            return Ok(None);
        }
        loop {
            match self.rx.recv().await {
                Some(SessionEvent::Data(data)) => {
                    if data.is_empty() {
                        continue;
                    }
                    return Ok(Some(data));
                }
                Some(SessionEvent::Closed) | None => {
                    self.done = true;
                    self.ctrl.closed.store(true, Ordering::Relaxed);
                    return Ok(None);
                }
            }
        }
    }
}

impl PacketReader for MuxUdpReader {
    fn read_packet<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = io::Result<Option<Vec<u8>>>> + Send + 'a>> {
        Box::pin(self.read_next())
    }
}

pub struct MuxUdpWriter {
    ctrl: Arc<UdpControl>,
}

impl MuxUdpWriter {
    fn write_next(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if data.len() > 8192 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mux udp payload exceeds 8192 bytes",
            ));
        }
        if self.ctrl.closed.load(Ordering::Relaxed) || self.ctrl.worker.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "mux udp closed"));
        }
        let frame = build_data_frame(self.ctrl.session_id, data);
        self.ctrl
            .worker
            .frame_tx
            .send(frame)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mux writer stopped"))
    }
}

impl PacketWriter for MuxUdpWriter {
    fn write_packet<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move { self.write_next(data) })
    }
}

pub async fn dial_tcp(
    app: &Arc<App>,
    outbound: &Arc<OutboundSpec>,
    target: &Destination,
) -> Result<BoxedStream, String> {
    let max_conc = outbound
        .mux
        .as_ref()
        .map(|m| if m.concurrency <= 0 { 8usize } else { m.concurrency as usize })
        .unwrap_or(8);
    let manager = manager_for(outbound, false, max_conc);
    let (worker, session_id, rx) = manager.allocate(app, outbound, 1, target).await?;
    Ok(Box::new(MuxTcpStream::new(worker, session_id, rx)))
}

pub async fn dial_udp(
    app: &Arc<App>,
    outbound: &Arc<OutboundSpec>,
    target: &Destination,
    separate: bool,
    max_concurrency: usize,
) -> Result<(Box<dyn PacketReader>, Box<dyn PacketWriter>), String> {
    let manager = manager_for(outbound, separate, max_concurrency);
    let (worker, session_id, rx) = manager.allocate(app, outbound, 2, target).await?;
    let ctrl = Arc::new(UdpControl {
        worker,
        session_id,
        closed: AtomicBool::new(false),
    });
    Ok((
        Box::new(MuxUdpReader {
            ctrl: ctrl.clone(),
            rx,
            done: false,
        }),
        Box::new(MuxUdpWriter { ctrl }),
    ))
}
