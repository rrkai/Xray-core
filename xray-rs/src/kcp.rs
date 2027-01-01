use crate::net::{Address, Destination};
use crate::proxy::BoxedStream;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Notify;

pub const DATA_OVERHEAD: u32 = 18;

#[derive(Clone, Debug)]
pub struct KcpConfig {
    pub mtu: u32,
    pub tti: u32,
    pub uplink_capacity: u32,
    pub downlink_capacity: u32,
    pub cwnd_multiplier: u32,
    pub max_sending_window: u32,
}

impl Default for KcpConfig {
    fn default() -> Self {
        Self {
            mtu: 1350,
            tti: 50,
            uplink_capacity: 5,
            downlink_capacity: 20,
            cwnd_multiplier: 1,
            max_sending_window: 2 * 1024 * 1024,
        }
    }
}

impl KcpConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.mtu < 21 {
            return Err("Mtu must be at least 21".to_string());
        }
        if self.tti < 10 || self.tti > 1000 {
            return Err(format!("invalid mKCP TTI: {}", self.tti));
        }
        if self.cwnd_multiplier < 1 {
            return Err("CwndMultiplier must be at least 1".to_string());
        }
        if self.sending_buffer_size() == 0 {
            return Err("MaxSendingWindow must be >= Mtu".to_string());
        }
        Ok(())
    }

    pub fn sending_in_flight_size(&self) -> u32 {
        let size = self
            .uplink_capacity
            .saturating_mul(1024 * 1024)
            / self.mtu
            / (1000 / self.tti);
        size.max(8)
    }

    pub fn receiving_in_flight_size(&self) -> u32 {
        let size = self
            .downlink_capacity
            .saturating_mul(1024 * 1024)
            / self.mtu
            / (1000 / self.tti);
        size.max(8)
    }

    pub fn sending_buffer_size(&self) -> u32 {
        self.max_sending_window / self.mtu
    }
}

#[derive(Clone, Debug)]
enum Segment {
    Data {
        conv: u16,
        opt: u8,
        timestamp: u32,
        number: u32,
        sending_next: u32,
        payload: Vec<u8>,
    },
    Ack {
        conv: u16,
        opt: u8,
        receiving_window: u32,
        receiving_next: u32,
        timestamp: u32,
        numbers: Vec<u32>,
    },
    Cmd {
        conv: u16,
        cmd: u8,
        opt: u8,
        sending_next: u32,
        receiving_next: u32,
        peer_rto: u32,
    },
}

impl Segment {
    fn conv(&self) -> u16 {
        match self {
            Segment::Data { conv, .. }
            | Segment::Ack { conv, .. }
            | Segment::Cmd { conv, .. } => *conv,
        }
    }
    fn cmd(&self) -> u8 {
        match self {
            Segment::Data { .. } => 1,
            Segment::Ack { .. } => 0,
            Segment::Cmd { cmd, .. } => *cmd,
        }
    }
}

fn parse_segments(mut buf: &[u8]) -> Vec<Segment> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let conv = u16::from_be_bytes([buf[0], buf[1]]);
        let cmd = buf[2];
        let opt = buf[3];
        buf = &buf[4..];
        match cmd {
            1 => {
                if buf.len() < 15 {
                    break;
                }
                let timestamp =
                    u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let number = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
                let sending_next =
                    u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                let data_len = u16::from_be_bytes([buf[12], buf[13]]) as usize;
                buf = &buf[14..];
                if buf.len() < data_len {
                    break;
                }
                let payload = buf[..data_len].to_vec();
                buf = &buf[data_len..];
                out.push(Segment::Data {
                    conv,
                    opt,
                    timestamp,
                    number,
                    sending_next,
                    payload,
                });
            }
            0 => {
                if buf.len() < 13 {
                    break;
                }
                let receiving_window =
                    u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let receiving_next =
                    u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
                let timestamp =
                    u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                let count = buf[12] as usize;
                if buf.len() < 13 + count * 4 {
                    break;
                }
                let mut numbers = Vec::with_capacity(count);
                let mut p = 13;
                for _ in 0..count {
                    numbers.push(u32::from_be_bytes([
                        buf[p],
                        buf[p + 1],
                        buf[p + 2],
                        buf[p + 3],
                    ]));
                    p += 4;
                }
                buf = &buf[p..];
                out.push(Segment::Ack {
                    conv,
                    opt,
                    receiving_window,
                    receiving_next,
                    timestamp,
                    numbers,
                });
            }
            _ => {
                if buf.len() < 12 {
                    break;
                }
                let sending_next =
                    u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let receiving_next =
                    u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
                let peer_rto =
                    u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                buf = &buf[12..];
                out.push(Segment::Cmd {
                    conv,
                    cmd,
                    opt,
                    sending_next,
                    receiving_next,
                    peer_rto,
                });
            }
        }
    }
    out
}

fn serialize_data(
    conv: u16,
    opt: u8,
    timestamp: u32,
    number: u32,
    sending_next: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(18 + payload.len());
    out.extend_from_slice(&conv.to_be_bytes());
    out.push(1);
    out.push(opt);
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(&number.to_be_bytes());
    out.extend_from_slice(&sending_next.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn serialize_ack(
    conv: u16,
    opt: u8,
    receiving_window: u32,
    receiving_next: u32,
    timestamp: u32,
    numbers: &[u32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(17 + numbers.len() * 4);
    out.extend_from_slice(&conv.to_be_bytes());
    out.push(0);
    out.push(opt);
    out.extend_from_slice(&receiving_window.to_be_bytes());
    out.extend_from_slice(&receiving_next.to_be_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.push(numbers.len() as u8);
    for n in numbers {
        out.extend_from_slice(&n.to_be_bytes());
    }
    out
}

fn serialize_cmd(
    conv: u16,
    cmd: u8,
    opt: u8,
    sending_next: u32,
    receiving_next: u32,
    peer_rto: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&conv.to_be_bytes());
    out.push(cmd);
    out.push(opt);
    out.extend_from_slice(&sending_next.to_be_bytes());
    out.extend_from_slice(&receiving_next.to_be_bytes());
    out.extend_from_slice(&peer_rto.to_be_bytes());
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LinkState {
    Active,
    ReadyToClose,
    PeerClosed,
    Terminating,
    PeerTerminating,
    Terminated,
}

#[derive(Clone, Copy)]
struct RoundTrip {
    variation: u32,
    srtt: u32,
    rto: u32,
    min_rtt: u32,
    updated_timestamp: u32,
}

impl RoundTrip {
    fn new(min_rtt: u32) -> Self {
        Self {
            variation: 0,
            srtt: 0,
            rto: 100,
            min_rtt,
            updated_timestamp: 0,
        }
    }
    fn update(&mut self, rtt: u32, current: u32) {
        if rtt > 0x7FFFFFFF {
            return;
        }
        if self.srtt == 0 {
            self.srtt = rtt;
            self.variation = rtt / 2;
        } else {
            let delta = if self.srtt > rtt {
                self.srtt - rtt
            } else {
                rtt - self.srtt
            };
            self.variation = (3 * self.variation + delta) / 4;
            self.srtt = (7 * self.srtt + rtt) / 8;
            if self.srtt < self.min_rtt {
                self.srtt = self.min_rtt;
            }
        }
        let rto = if self.min_rtt < 4 * self.variation {
            self.srtt + 4 * self.variation
        } else {
            self.srtt + self.variation
        };
        let rto = rto.min(10000);
        self.rto = rto * 5 / 4;
        self.updated_timestamp = current;
    }
    fn update_peer_rto(&mut self, rto: u32, current: u32) {
        if current.wrapping_sub(self.updated_timestamp) < 3000 {
            return;
        }
        self.updated_timestamp = current;
        self.rto = rto;
    }
}

struct AckEntry {
    number: u32,
    timestamp: u32,
    next_flush: u32,
}

struct RecvState {
    window: BTreeMap<u32, Vec<u8>>,
    next: u32,
    window_size: u32,
    read_buf: VecDeque<u8>,
    acklist: Vec<AckEntry>,
    dirty: bool,
}

struct SendSeg {
    number: u32,
    payload: Vec<u8>,
    timestamp: u32,
    timeout: u32,
    transmit: u32,
}

struct SendState {
    window: VecDeque<SendSeg>,
    next: u32,
    first_unack: u32,
    remote_next: u32,
    control_window: u32,
    window_size: u32,
    first_unack_updated: bool,
    total_in_flight: u32,
}

struct State {
    conv: u16,
    link: LinkState,
    state_begin: u32,
    last_incoming: u32,
    last_ping: u32,
    last_terminate: Option<u32>,
    mss: u32,
    ack_limit: usize,
    roundtrip: RoundTrip,
    recv: RecvState,
    send: SendState,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

struct Inner {
    cfg: KcpConfig,
    start: Instant,
    state: StdMutex<State>,
    socket: Arc<UdpSocket>,
    dest: Option<SocketAddr>,
    mask: Option<Arc<crate::finalmask::UdpMaskState>>,
    mask_peer: Option<SocketAddr>,
    dropped: AtomicBool,
    dropped_notify: Notify,
    bg_notify: Notify,
}

fn wake(w: &mut Option<Waker>) {
    if let Some(waker) = w.take() {
        waker.wake();
    }
}

impl State {
    fn close_write(&mut self) {
        self.send.window.clear();
        self.send.first_unack_updated = true;
    }

    fn set_state(&mut self, next: LinkState, current: u32) {
        if self.link == next {
            return;
        }
        self.link = next;
        self.state_begin = current;
        match next {
            LinkState::ReadyToClose => {}
            LinkState::PeerClosed => self.close_write(),
            LinkState::Terminating => {
                self.close_write();
                self.last_terminate = None;
            }
            LinkState::PeerTerminating => {
                self.close_write();
            }
            LinkState::Terminated => {
                self.close_write();
                wake(&mut self.read_waker);
                wake(&mut self.write_waker);
            }
            LinkState::Active => {}
        }
    }

    fn on_peer_closed(&mut self, current: u32) {
        match self.link {
            LinkState::ReadyToClose => self.set_state(LinkState::Terminating, current),
            LinkState::Active => self.set_state(LinkState::PeerClosed, current),
            _ => {}
        }
    }

    fn close_local(&mut self, current: u32) {
        match self.link {
            LinkState::Active => self.set_state(LinkState::ReadyToClose, current),
            LinkState::PeerClosed => self.set_state(LinkState::Terminating, current),
            LinkState::PeerTerminating => self.set_state(LinkState::Terminated, current),
            _ => {}
        }
        wake(&mut self.read_waker);
        wake(&mut self.write_waker);
    }

    fn first_unacked_update(&mut self) {
        let old = self.send.first_unack;
        self.send.first_unack = if let Some(seg) = self.send.window.front() {
            seg.number
        } else {
            self.send.next
        };
        if old != self.send.first_unack {
            self.send.first_unack_updated = true;
        }
    }

    fn remove_sent(&mut self, number: u32) -> bool {
        if let Some(pos) = self.send.window.iter().position(|s| s.number == number) {
            self.send.window.remove(pos);
            if self.send.total_in_flight > 0 {
                self.send.total_in_flight -= 1;
            }
            self.first_unacked_update();
            true
        } else {
            false
        }
    }

    fn process_receiving_next(&mut self, una: u32) {
        while let Some(front) = self.send.window.front() {
            if front.number < una {
                self.send.window.pop_front();
                if self.send.total_in_flight > 0 {
                    self.send.total_in_flight -= 1;
                }
            } else {
                break;
            }
        }
        self.first_unacked_update();
    }

    fn process_ack(&mut self, number: u32) -> bool {
        if number.wrapping_sub(self.send.first_unack) > 0x7FFFFFFF
            || number.wrapping_sub(self.send.next) < 0x7FFFFFFF
        {
            return false;
        }
        self.remove_sent(number)
    }

    fn handle_fast_ack(&mut self, maxack: u32, rto: u32) {
        for seg in self.send.window.iter_mut() {
            if maxack == seg.number || maxack.wrapping_sub(seg.number) > 0x7FFFFFFF {
                break;
            }
            if seg.transmit > 0 && seg.timeout > rto / 3 {
                seg.timeout -= rto / 3;
            }
        }
    }

    fn process_ack_segment(
        &mut self,
        current: u32,
        receiving_window: u32,
        receiving_next: u32,
        timestamp: u32,
        numbers: &[u32],
        rto: u32,
    ) {
        if self.send.remote_next < receiving_window {
            self.send.remote_next = receiving_window;
        }
        self.process_receiving_next(receiving_next);
        if numbers.is_empty() {
            return;
        }
        let mut maxack = 0u32;
        let mut maxack_removed = false;
        for &number in numbers {
            let removed = self.process_ack(number);
            if maxack < number {
                maxack = number;
                maxack_removed = removed;
            }
        }
        if maxack_removed {
            self.handle_fast_ack(maxack, rto);
            if current.wrapping_sub(timestamp) < 10000 {
                self.roundtrip.update(current.wrapping_sub(timestamp), current);
            }
        }
    }

    fn process_data_segment(
        &mut self,
        current: u32,
        opt: u8,
        timestamp: u32,
        number: u32,
        sending_next: u32,
        payload: Vec<u8>,
    ) {
        if opt & 1 != 0 {
            self.on_peer_closed(current);
        }
        let idx = number.wrapping_sub(self.recv.next);
        if idx >= self.recv.window_size {
            return;
        }
        // clear acknowledged numbers before sending_next
        self.recv.acklist.retain(|e| e.number >= sending_next);
        if self.recv.acklist.len() < 128 {
            self.recv.acklist.push(AckEntry {
                number,
                timestamp,
                next_flush: 0,
            });
            self.recv.dirty = true;
        }
        self.recv.window.entry(number).or_insert(payload);
    }

    fn process_cmd(
        &mut self,
        current: u32,
        cmd: u8,
        opt: u8,
        sending_next: u32,
        receiving_next: u32,
        peer_rto: u32,
    ) {
        if opt & 1 != 0 {
            self.on_peer_closed(current);
        }
        if cmd == 2 {
            match self.link {
                LinkState::Active | LinkState::PeerClosed => {
                    self.set_state(LinkState::PeerTerminating, current)
                }
                LinkState::ReadyToClose => self.set_state(LinkState::Terminating, current),
                LinkState::Terminating => self.set_state(LinkState::Terminated, current),
                _ => {}
            }
        }
        if opt & 1 != 0 || cmd == 2 {
            wake(&mut self.read_waker);
            wake(&mut self.write_waker);
        }
        self.process_receiving_next(receiving_next);
        self.recv.acklist.retain(|e| e.number >= sending_next);
        self.roundtrip.update_peer_rto(peer_rto, current);
    }
}

impl Inner {
    fn elapsed(&self) -> u32 {
        self.start.elapsed().as_millis().min(u32::MAX as u128) as u32
    }

    fn input(self: &Arc<Self>, segments: Vec<Segment>) {
        if segments.is_empty() {
            return;
        }
        let mut st = self.state.lock().unwrap();
        if st.link == LinkState::Terminated {
            return;
        }
        let current = self.elapsed();
        st.last_incoming = current;
        for seg in segments {
            if seg.conv() != st.conv {
                break;
            }
            match seg {
                Segment::Data {
                    opt,
                    timestamp,
                    number,
                    sending_next,
                    payload,
                    ..
                } => {
                    st.process_data_segment(
                        current,
                        opt,
                        timestamp,
                        number,
                        sending_next,
                        payload,
                    );
                    if st.recv.window.contains_key(&st.recv.next) {
                        wake(&mut st.read_waker);
                    }
                }
                Segment::Ack {
                    opt,
                    receiving_window,
                    receiving_next,
                    timestamp,
                    numbers,
                    ..
                } => {
                    if opt & 1 != 0 {
                        st.on_peer_closed(current);
                    }
                    let rto = st.roundtrip.rto;
                    st.process_ack_segment(
                        current,
                        receiving_window,
                        receiving_next,
                        timestamp,
                        &numbers,
                        rto,
                    );
                    wake(&mut st.write_waker);
                }
                Segment::Cmd {
                    cmd,
                    opt,
                    sending_next,
                    receiving_next,
                    peer_rto,
                    ..
                } => {
                    st.process_cmd(
                        current,
                        cmd,
                        opt,
                        sending_next,
                        receiving_next,
                        peer_rto,
                    );
                    wake(&mut st.write_waker);
                }
            }
        }
        drop(st);
        self.bg_notify.notify_one();
    }

    fn flush_once(self: &Arc<Self>) -> (Vec<Vec<u8>>, bool) {
        let mut packets = Vec::new();
        let mut st = self.state.lock().unwrap();
        if st.link == LinkState::Terminated {
            return (packets, true);
        }
        let current = self.elapsed();
        if (st.link == LinkState::Active || st.link == LinkState::PeerClosed)
            && current.wrapping_sub(st.last_incoming) >= 30000
        {
            st.close_local(current);
        }
        if st.link == LinkState::ReadyToClose && st.send.window.is_empty() {
            st.set_state(LinkState::Terminating, current);
        }
        if st.link == LinkState::Terminating {
            let need_send = match st.last_terminate {
                None => true,
                Some(last) => current.wrapping_sub(last) >= 1000,
            };
            if need_send {
                let opt = if st.link == LinkState::ReadyToClose { 1 } else { 0 };
                packets.push(serialize_cmd(
                    st.conv,
                    2,
                    opt,
                    st.send.first_unack,
                    st.recv.next,
                    st.roundtrip.rto,
                ));
                st.last_terminate = Some(current);
                st.last_ping = current;
            }
            if current.wrapping_sub(st.state_begin) > 8000 {
                st.set_state(LinkState::Terminated, current);
                wake(&mut st.read_waker);
                wake(&mut st.write_waker);
                return (packets, true);
            }
            return (packets, false);
        }
        if st.link == LinkState::PeerTerminating
            && current.wrapping_sub(st.state_begin) > 4000
        {
            st.set_state(LinkState::Terminating, current);
        }
        if st.link == LinkState::ReadyToClose
            && current.wrapping_sub(st.state_begin) > 15000
        {
            st.set_state(LinkState::Terminating, current);
        }

        // flush acks
        if st.recv.dirty || !st.recv.acklist.is_empty() {
            let rto = st.roundtrip.rto;
            let mut candidates = Vec::new();
            let mut seg_numbers: Vec<u32> = Vec::new();
            let mut seg_ts = 0u32;
            let opt = if st.link == LinkState::ReadyToClose { 1 } else { 0 };
            let limit = st.ack_limit;
            let mut idx = 0usize;
            while idx < st.recv.acklist.len() {
                let entry = &mut st.recv.acklist[idx];
                if entry.next_flush > current {
                    if entry.next_flush != u32::MAX {
                        candidates.push(entry.number);
                    }
                    idx += 1;
                    continue;
                }
                let number = entry.number;
                let ts = entry.timestamp;
                if ts.wrapping_sub(seg_ts) < 0x7FFFFFFF {
                    seg_ts = ts;
                }
                seg_numbers.push(number);
                let timeout = (rto / 2).max(20);
                entry.next_flush = current.wrapping_add(timeout);
                if seg_numbers.len() >= limit {
                    packets.push(serialize_ack(
                        st.conv,
                        opt,
                        st.recv.next.wrapping_add(st.recv.window_size),
                        st.recv.next,
                        seg_ts,
                        &seg_numbers,
                    ));
                    seg_numbers.clear();
                    seg_ts = 0;
                    st.recv.dirty = false;
                }
                idx += 1;
            }
            if st.recv.dirty || !seg_numbers.is_empty() {
                for n in candidates {
                    if seg_numbers.len() >= limit {
                        break;
                    }
                    seg_numbers.push(n);
                }
                if !seg_numbers.is_empty() || st.recv.dirty {
                    packets.push(serialize_ack(
                        st.conv,
                        opt,
                        st.recv.next.wrapping_add(st.recv.window_size),
                        st.recv.next,
                        seg_ts,
                        &seg_numbers,
                    ));
                }
                st.recv.dirty = false;
            }
        }

        // flush sending window
        let rto = st.roundtrip.rto;
        let mut cwnd = self.cfg.sending_in_flight_size();
        let unacked = st.send.remote_next.wrapping_sub(st.send.first_unack);
        if cwnd > unacked {
            cwnd = unacked;
        }
        if cwnd > st.send.control_window {
            cwnd = st.send.control_window;
        }
        cwnd = cwnd.saturating_mul(self.cfg.cwnd_multiplier);
        let opt = if st.link == LinkState::ReadyToClose { 1 } else { 0 };
        let conv = st.conv;
        let mut in_flight: u32 = 0;
        let mut lost: u32 = 0;
        let mut to_send: Vec<(usize, Vec<u8>)> = Vec::new();
        {
            let send = &mut st.send;
            for (i, seg) in send.window.iter_mut().enumerate() {
                if current.wrapping_sub(seg.timeout) >= 0x7FFFFFFF {
                    continue;
                }
                if seg.transmit == 0 {
                    send.total_in_flight += 1;
                } else {
                    lost += 1;
                }
                seg.timeout = current.wrapping_add(rto);
                seg.timestamp = current;
                seg.transmit += 1;
                to_send.push((
                    i,
                    serialize_data(
                        conv,
                        opt,
                        seg.timestamp,
                        seg.number,
                        send.first_unack,
                        &seg.payload,
                    ),
                ));
                in_flight += 1;
                if in_flight >= cwnd {
                    break;
                }
            }
        }
        if !to_send.is_empty() {
            packets.extend(to_send.into_iter().map(|(_, p)| p));
            if in_flight > 0 && st.send.total_in_flight != 0 {
                let rate = lost * 100 / st.send.total_in_flight;
                if rate >= 15 {
                    st.send.control_window = 3 * st.send.control_window / 4;
                }
                if rate <= 5 {
                    st.send.control_window += st.send.control_window / 4;
                }
                if st.send.control_window < 16 {
                    st.send.control_window = 16;
                }
                let max_cwnd = self.cfg.sending_in_flight_size();
                if st.send.control_window > max_cwnd {
                    st.send.control_window = max_cwnd;
                }
            }
            st.send.first_unack_updated = false;
        } else if st.send.first_unack_updated {
            // ping peer to report updated first unack
        }
        if st.send.first_unack_updated {
            st.send.first_unack_updated = false;
            st.last_ping = current;
            packets.push(serialize_cmd(
                st.conv,
                3,
                opt,
                st.send.first_unack,
                st.recv.next,
                st.roundtrip.rto,
            ));
        }

        if current.wrapping_sub(st.last_ping) >= 3000 {
            st.last_ping = current;
            packets.push(serialize_cmd(
                st.conv,
                3,
                opt,
                st.send.first_unack,
                st.recv.next,
                st.roundtrip.rto,
            ));
        }
        (packets, false)
    }
}

async fn background(inner: Arc<Inner>) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            _ = inner.bg_notify.notified() => {}
        }
        let (packets, stop) = inner.flush_once();
        for pkt in packets {
            if let Some(mask) = &inner.mask {
                let target = match inner.dest {
                    Some(dest) => Some((dest, false)),
                    None => inner.mask_peer.map(|p| (p, true)),
                };
                if let Some((dest, connected)) = target {
                    if let Err(e) = mask
                        .send_outgoing(&inner.socket, dest, connected, &pkt)
                        .await
                    {
                        crate::log_debug!("kcp masked send failed: {}", e);
                    }
                }
            } else {
                let res = match inner.dest {
                    Some(dest) => inner.socket.send_to(&pkt, dest).await,
                    None => inner.socket.send(&pkt).await,
                };
                if let Err(e) = res {
                    crate::log_debug!("kcp send failed: {}", e);
                }
            }
        }
        if stop {
            break;
        }
    }
}

pub struct KcpConnection {
    inner: Arc<Inner>,
    reader_handle: StdMutex<Option<tokio::task::JoinHandle<()>>>,
}

impl KcpConnection {
    fn new_inner(
        cfg: KcpConfig,
        socket: Arc<UdpSocket>,
        dest: Option<SocketAddr>,
        conv: u16,
        reader_handle: Option<tokio::task::JoinHandle<()>>,
        mask: Option<Arc<crate::finalmask::UdpMaskState>>,
        mask_peer: Option<SocketAddr>,
    ) -> Arc<Self> {
        let mss = cfg.mtu - DATA_OVERHEAD;
        let state = State {
            conv,
            link: LinkState::Active,
            state_begin: 0,
            last_incoming: 0,
            last_ping: 0,
            last_terminate: None,
            mss,
            ack_limit: ((cfg.mtu - 17) / 4).clamp(1, 128) as usize,
            roundtrip: RoundTrip::new(cfg.tti),
            recv: RecvState {
                window: BTreeMap::new(),
                next: 0,
                window_size: cfg.receiving_in_flight_size(),
                read_buf: VecDeque::new(),
                acklist: Vec::new(),
                dirty: false,
            },
            send: SendState {
                window: VecDeque::new(),
                next: 0,
                first_unack: 0,
                remote_next: 32,
                control_window: cfg.sending_in_flight_size(),
                window_size: cfg.sending_buffer_size(),
                first_unack_updated: false,
                total_in_flight: 0,
            },
            read_waker: None,
            write_waker: None,
        };
        let inner = Arc::new(Inner {
            cfg,
            start: Instant::now(),
            state: StdMutex::new(state),
            socket,
            dest,
            mask,
            mask_peer,
            dropped: AtomicBool::new(false),
            dropped_notify: Notify::new(),
            bg_notify: Notify::new(),
        });
        tokio::spawn(background(inner.clone()));
        Arc::new(Self {
            inner,
            reader_handle: StdMutex::new(reader_handle),
        })
    }

    fn new_client(
        cfg: KcpConfig,
        socket: Arc<UdpSocket>,
        conv: u16,
        mask: Option<Arc<crate::finalmask::UdpMaskState>>,
        remote: Option<SocketAddr>,
    ) -> Arc<Self> {
        let decode_peer = remote.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        let conn = Self::new_inner(cfg, socket, None, conv, None, mask, remote);
        let inner_weak = Arc::downgrade(&conn.inner);
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let Some(inner) = inner_weak.upgrade() else {
                    break;
                };
                if inner.dropped.load(Ordering::Relaxed) {
                    break;
                }
                let recv = inner.socket.recv(&mut buf);
                tokio::select! {
                    _ = inner.dropped_notify.notified() => break,
                    r = recv => {
                        match r {
                            Ok(n) if n > 0 => {
                                let data = match &inner.mask {
                                    Some(mask) => match mask.decode_incoming(&buf[..n], decode_peer) {
                                        Some(d) => d,
                                        None => continue,
                                    },
                                    None => buf[..n].to_vec(),
                                };
                                let segs = parse_segments(&data);
                                inner.input(segs);
                            }
                            Ok(_) => {}
                            Err(e) => {
                                let transient = matches!(
                                    e.kind(),
                                    io::ErrorKind::ConnectionRefused
                                        | io::ErrorKind::ConnectionReset
                                        | io::ErrorKind::TimedOut
                                        | io::ErrorKind::Interrupted
                                        | io::ErrorKind::WouldBlock
                                ) || matches!(e.raw_os_error(), Some(101 | 104 | 110 | 111 | 113));
                                if transient {
                                    crate::log_debug!("kcp client recv transient error: {}", e);
                                    continue;
                                }
                                crate::log_debug!("kcp client recv failed: {}", e);
                                break;
                            }
                        }
                    }
                }
            }
        });
        *conn.reader_handle.lock().unwrap() = Some(reader);
        conn
    }

    fn new_listener(
        cfg: KcpConfig,
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
        conv: u16,
        mask: Option<Arc<crate::finalmask::UdpMaskState>>,
    ) -> Arc<Self> {
        Self::new_inner(cfg, socket, Some(peer), conv, None, mask, None)
    }

    fn input(&self, segments: Vec<Segment>) {
        self.inner.input(segments);
    }

    pub fn conv(&self) -> u16 {
        self.inner.state.lock().unwrap().conv
    }

    pub fn is_terminated(&self) -> bool {
        self.inner.state.lock().unwrap().link == LinkState::Terminated
    }

    pub fn close(&self) {
        let mut st = self.inner.state.lock().unwrap();
        if st.link == LinkState::Terminated {
            return;
        }
        let cur = self.inner.elapsed();
        st.close_local(cur);
        drop(st);
        self.inner.bg_notify.notify_one();
    }

    fn poll_read_shared(
        &self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut st = self.inner.state.lock().unwrap();
        loop {
            if matches!(
                st.link,
                LinkState::ReadyToClose | LinkState::Terminating | LinkState::Terminated
            ) {
                return Poll::Ready(Ok(()));
            }
            if st.recv.read_buf.is_empty() {
                loop {
                    let next = st.recv.next;
                    if let Some(payload) = st.recv.window.remove(&next) {
                        st.recv.next = next.wrapping_add(1);
                        st.recv.read_buf.extend(payload);
                    } else {
                        break;
                    }
                }
            }
            if !st.recv.read_buf.is_empty() {
                let n = out.remaining().min(st.recv.read_buf.len());
                let bytes: Vec<u8> = st.recv.read_buf.drain(..n).collect();
                out.put_slice(&bytes);
                return Poll::Ready(Ok(()));
            }
            if st.link == LinkState::PeerTerminating {
                return Poll::Ready(Ok(()));
            }
            st.read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
    }

    fn poll_write_shared(
        &self,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut st = self.inner.state.lock().unwrap();
        if st.link != LinkState::Active {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "kcp connection closed",
            )));
        }
        let mss = st.mss as usize;
        let mut written = 0usize;
        while written < buf.len() {
            if st.send.window.len() > st.send.window_size as usize {
                break;
            }
            let chunk = (buf.len() - written).min(mss);
            let number = st.send.next;
            st.send.next = st.send.next.wrapping_add(1);
            st.send.window.push_back(SendSeg {
                number,
                payload: buf[written..written + chunk].to_vec(),
                timestamp: 0,
                timeout: 0,
                transmit: 0,
            });
            written += chunk;
        }
        if written == 0 {
            st.write_waker = Some(_cx.waker().clone());
            return Poll::Pending;
        }
        drop(st);
        self.inner.bg_notify.notify_one();
        Poll::Ready(Ok(written))
    }

    fn poll_shutdown_shared(&self) -> Poll<io::Result<()>> {
        self.close();
        Poll::Ready(Ok(()))
    }
}

impl Drop for KcpConnection {
    fn drop(&mut self) {
        {
            let cur = self.inner.elapsed();
            let mut st = self.inner.state.lock().unwrap();
            st.close_local(cur);
        }
        self.inner.dropped.store(true, Ordering::Relaxed);
        self.inner.dropped_notify.notify_waiters();
        if let Some(h) = self.reader_handle.lock().unwrap().take() {
            h.abort();
        }
        self.inner.bg_notify.notify_one();
    }
}

impl AsyncRead for KcpConnection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_read_shared(cx, buf)
    }
}

impl AsyncWrite for KcpConnection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_shared(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.bg_notify.notify_one();
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_shutdown_shared()
    }
}

struct KcpStreamHandle(Arc<KcpConnection>);

impl AsyncRead for KcpStreamHandle {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.poll_read_shared(cx, buf)
    }
}

impl AsyncWrite for KcpStreamHandle {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.poll_write_shared(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.inner.bg_notify.notify_one();
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.close();
        Poll::Ready(Ok(()))
    }
}

pub async fn dial(
    server: &Destination,
    cfg: &KcpConfig,
    resolver: Option<&crate::dns::DnsResolver>,
    finalmask: Option<&crate::finalmask::FinalMaskSpec>,
) -> Result<BoxedStream, String> {
    cfg.validate()?;
    let mask = match finalmask {
        Some(fm) if !fm.udp.is_empty() => Some(Arc::new(
            crate::finalmask::UdpMaskState::new(&fm.udp)?,
        )),
        _ => None,
    };
    let addr = match &server.address {
        Address::Ip(ip) => SocketAddr::new(*ip, server.port),
        Address::Domain(domain) => {
            if let Some(resolver) = resolver {
                SocketAddr::new(resolver.resolve_one(domain, server.port, None).await?, server.port)
            } else {
                let iter = tokio::net::lookup_host((domain.as_str(), server.port))
                    .await
                    .map_err(|e| format!("failed to resolve {}: {}", domain, e))?;
                iter.into_iter()
                    .next()
                    .ok_or_else(|| format!("no address for {}", domain))?
            }
        }
    };
    let bind: SocketAddr = match addr {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let sock = Arc::new(
        UdpSocket::bind(bind)
            .await
            .map_err(|e| format!("failed to bind kcp udp socket: {}", e))?,
    );
    sock.connect(addr)
        .await
        .map_err(|e| format!("failed to connect kcp udp socket: {}", e))?;
    let conv = (rand::random::<u16>()) | 1;
    let conn = KcpConnection::new_client(cfg.clone(), sock, conv, mask, Some(addr));
    Ok(Box::new(KcpConnectionStream(conn)))
}

pub struct KcpConnectionStream(Arc<KcpConnection>);

impl AsyncRead for KcpConnectionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.poll_read_shared(cx, buf)
    }
}
impl AsyncWrite for KcpConnectionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.poll_write_shared(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.inner.bg_notify.notify_one();
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.close();
        Poll::Ready(Ok(()))
    }
}

pub async fn serve_inbound(
    app: Arc<crate::app::App>,
    spec: Arc<crate::inbound::InboundSpec>,
    prepared: Arc<crate::transport::PreparedInbound>,
    socket: Arc<UdpSocket>,
) -> Result<(), String> {
    let cfg = spec
        .stream
        .kcp
        .as_ref()
        .map(|k| k.to_config())
        .unwrap_or_default();
    cfg.validate()?;
    let mask = match spec.stream.finalmask.as_ref() {
        Some(fm) if !fm.udp.is_empty() => Some(Arc::new(
            crate::finalmask::UdpMaskState::new(&fm.udp)?,
        )),
        _ => None,
    };
    let local_addr = socket
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::new(spec.listen, spec.ports.first().copied().unwrap_or(0)));
    let sessions: Arc<StdMutex<HashMap<(SocketAddr, u16), Arc<KcpConnection>>>> =
        Arc::new(StdMutex::new(HashMap::new()));
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, peer) = socket
            .recv_from(&mut buf)
            .await
            .map_err(|e| format!("kcp udp recv failed: {}", e))?;
        if n == 0 {
            continue;
        }
        let data = match &mask {
            Some(m) => match m.decode_incoming(&buf[..n], peer) {
                Some(d) => d,
                None => continue,
            },
            None => buf[..n].to_vec(),
        };
        let segments = parse_segments(&data);
        if segments.is_empty() {
            continue;
        }
        let conv = segments[0].conv();
        let key = (peer, conv);
        let existing = { sessions.lock().unwrap().get(&key).cloned() };
        if let Some(conn) = existing {
            conn.input(segments);
            continue;
        }
        if segments[0].cmd() == 2 {
            continue;
        }
        if sessions.lock().unwrap().len() >= 4096 {
            continue;
        }
        let conn = KcpConnection::new_listener(
            cfg.clone(),
            socket.clone(),
            peer,
            conv,
            mask.clone(),
        );
        conn.input(segments);
        sessions.lock().unwrap().insert(key, conn.clone());
        let app2 = app.clone();
        let spec2 = spec.clone();
        let prepared2 = prepared.clone();
        let sessions2 = sessions.clone();
        let sock2 = socket.clone();
        tokio::spawn(async move {
            let stream: BoxedStream = Box::new(KcpStreamHandle(conn.clone()));
            let res: Result<(), String> = async {
                let mut kcp_hs = app2.policy.user_policy(0).handshake;
                if kcp_hs.is_zero() {
                    kcp_hs = std::time::Duration::from_secs(60);
                }
                let (stream, tls_info) = tokio::time::timeout(
                    kcp_hs,
                    crate::transport::accept_inbound(&prepared2, stream, peer, local_addr),
                )
                .await
                .map_err(|_| "kcp transport handshake timeout".to_string())??;
                let effective_peer = tls_info
                    .as_ref()
                    .and_then(|i| i.peer_override)
                    .unwrap_or(peer);
                crate::inbound::dispatch_inbound(
                    app2,
                    spec2,
                    stream,
                    effective_peer,
                    local_addr,
                    tls_info,
                    None,
                )
                .await
            }
            .await;
            if let Err(e) = res {
                crate::log_debug!("kcp session from {} ended: {}", peer, e);
            }
            sessions2.lock().unwrap().remove(&key);
            drop(conn);
            drop(sock2);
        });
    }
}
