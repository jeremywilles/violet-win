//! Direct UDP path (`docs/agent-protocol.md` / `Direct.swift` / `direct.rs`):
//! RFC 5389 STUN discovery, UDP hole punching, HMAC-SHA256 authenticated
//! datagrams, and ordered go-back-N fragment delivery.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, info};

use crate::crypto::random_bytes;

type HmacSha256 = Hmac<Sha256>;

pub const KIND_PROBE: u8 = 1;
pub const KIND_PROBE_ACK: u8 = 2;
pub const KIND_DATA: u8 = 3;
pub const KIND_ACK: u8 = 4;
pub const KIND_PING: u8 = 5;

const MAGIC: u8 = b'V';
const HEADER_LEN: usize = 11;
const TAG_LEN: usize = 16;
pub const FRAGMENT_SIZE: usize = 1200;
pub const WINDOW: u32 = 12;
const PUNCH_DURATION: Duration = Duration::from_secs(20);
const SILENT_TIMEOUT: Duration = Duration::from_secs(8);
const PING_EVERY: Duration = Duration::from_millis(1500);
const PROBE_EVERY: Duration = Duration::from_millis(200);

/// Build an HMAC-SHA256 authenticated direct datagram.
pub fn build_packet(
    key: &[u8; 32],
    kind: u8,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(HEADER_LEN + payload.len() + TAG_LEN);
    pkt.push(MAGIC);
    pkt.push(kind);
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&ack.to_be_bytes());
    pkt.push(flags);
    pkt.extend_from_slice(payload);

    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(&pkt);
    let full: [u8; 32] = mac.finalize().into_bytes().into();
    pkt.extend_from_slice(&full[..TAG_LEN]);
    pkt
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet<'a> {
    pub kind: u8,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub payload: &'a [u8],
}

pub fn parse_packet<'a>(key: &[u8; 32], raw: &'a [u8]) -> Option<Packet<'a>> {
    if raw.len() < HEADER_LEN + TAG_LEN || raw[0] != MAGIC {
        return None;
    }
    let (body, tag) = raw.split_at(raw.len() - TAG_LEN);
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(body);
    let want: [u8; 32] = mac.finalize().into_bytes().into();
    let diff = want[..TAG_LEN]
        .iter()
        .zip(tag)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if diff != 0 {
        return None;
    }
    Some(Packet {
        kind: body[1],
        seq: u32::from_be_bytes(body[2..6].try_into().ok()?),
        ack: u32::from_be_bytes(body[6..10].try_into().ok()?),
        flags: body[10],
        payload: &body[HEADER_LEN..],
    })
}

/// Build an RFC 5389 STUN Binding Request.
pub fn stun_request(tx_id: &[u8; 12]) -> Vec<u8> {
    let mut req = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
    req.extend_from_slice(tx_id);
    req
}

/// Parse XOR-MAPPED-ADDRESS (0x0020) or MAPPED-ADDRESS (0x0001) from a STUN Binding Response.
pub fn stun_mapped(resp: &[u8], expected_ids: &[[u8; 12]]) -> Option<SocketAddrV4> {
    if resp.len() < 20
        || resp[0..2] != [0x01, 0x01]
        || resp[4..8] != [0x21, 0x12, 0xa4, 0x42]
        || !expected_ids.iter().any(|id| id.as_slice() == &resp[8..20])
    {
        return None;
    }
    let end = (20 + u16::from_be_bytes([resp[2], resp[3]]) as usize).min(resp.len());
    let mut at = 20;
    let mut plain = None;
    while at + 4 <= end {
        let kind = u16::from_be_bytes([resp[at], resp[at + 1]]);
        let len = u16::from_be_bytes([resp[at + 2], resp[at + 3]]) as usize;
        let val = resp.get(at + 4..at + 4 + len)?;
        if len >= 8 && val[1] == 1 {
            let port = u16::from_be_bytes([val[2], val[3]]);
            let ip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            match kind {
                0x0020 => {
                    return Some(SocketAddrV4::new(
                        Ipv4Addr::from(ip ^ 0x2112_a442),
                        port ^ 0x2112,
                    ));
                }
                0x0001 => plain = Some(SocketAddrV4::new(Ipv4Addr::from(ip), port)),
                _ => {}
            }
        }
        at += 4 + ((len + 3) / 4) * 4;
    }
    plain
}

struct Fragment {
    seq: u32,
    last: bool,
    data: Vec<u8>,
}

/// Pure go-back-N fragment transport state (mirrors `DirectTransport` in `Direct.swift`).
pub struct DirectTransport {
    key: [u8; 32],
    next: u32,
    acked: u32,
    sent: u32,
    queue: VecDeque<Fragment>,
    records: VecDeque<(u32, Vec<u8>)>,
    timer: Instant,
    pub rto: Duration,
    pub rtt: Duration,
    rewound: Instant,
    rewound_at: u32,
    expect: u32,
    partial: Vec<u8>,
    ack_due: bool,
}

impl DirectTransport {
    pub fn new(key: [u8; 32]) -> Self {
        let now = Instant::now();
        Self {
            key,
            next: 1,
            acked: 1,
            sent: 1,
            queue: VecDeque::new(),
            records: VecDeque::new(),
            timer: now,
            rto: Duration::from_millis(300),
            rtt: Duration::from_millis(100),
            rewound: now.checked_sub(Duration::from_secs(60)).unwrap_or(now),
            rewound_at: 0,
            expect: 1,
            partial: Vec::new(),
            ack_due: false,
        }
    }

    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn backlog(&self) -> u32 {
        self.next - self.sent
    }

    pub fn has_room(&self) -> bool {
        self.backlog() < WINDOW
    }

    pub fn enqueue(&mut self, record: Vec<u8>) {
        if record.is_empty() {
            self.queue.push_back(Fragment {
                seq: self.next,
                last: true,
                data: Vec::new(),
            });
            self.next += 1;
        } else {
            let chunks: Vec<&[u8]> = record.chunks(FRAGMENT_SIZE).collect();
            let total = chunks.len();
            for (idx, chunk) in chunks.into_iter().enumerate() {
                self.queue.push_back(Fragment {
                    seq: self.next,
                    last: idx + 1 == total,
                    data: chunk.to_vec(),
                });
                self.next += 1;
            }
        }
        self.records.push_back((self.next - 1, record));
    }

    pub fn take_unsent(&mut self) -> Vec<Vec<u8>> {
        self.queue.clear();
        self.records.drain(..).map(|(_, r)| r).collect()
    }

    fn on_ack(&mut self, ack: u32, now: Instant) {
        if ack <= self.acked || ack > self.sent {
            return;
        }
        self.acked = ack;
        self.timer = now;
        while self.queue.front().is_some_and(|f| f.seq < ack) {
            self.queue.pop_front();
        }
        while self.records.front().is_some_and(|(last, _)| *last < ack) {
            self.records.pop_front();
        }
    }

    fn rewind(&mut self, now: Instant) {
        self.sent = self.acked;
        self.timer = now;
        self.rewound = now;
        self.rewound_at = self.acked;
    }

    pub fn receive(&mut self, pkt: &Packet<'_>, now: Instant) -> Vec<Vec<u8>> {
        let min_gap = Duration::from_secs_f64((self.rtt.as_secs_f64() * 1.5).max(0.005));
        if pkt.kind == KIND_ACK
            && pkt.ack == self.acked
            && self.acked < self.sent
            && self.acked != self.rewound_at
            && now.duration_since(self.rewound) > min_gap
        {
            self.rewind(now);
        }
        self.on_ack(pkt.ack, now);
        if pkt.kind != KIND_DATA {
            return Vec::new();
        }
        self.ack_due = true;
        if pkt.seq != self.expect {
            return Vec::new();
        }
        self.expect += 1;
        self.partial.extend_from_slice(pkt.payload);
        if (pkt.flags & 1) == 0 {
            return Vec::new();
        }
        vec![std::mem::take(&mut self.partial)]
    }

    pub fn outgoing(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if self.acked < self.sent && now.duration_since(self.timer) > self.rto {
            self.rewind(now);
        }
        if self.acked == self.sent {
            self.timer = now;
        }
        while self.sent < self.next && self.sent - self.acked < WINDOW {
            let idx = (self.sent - self.acked) as usize;
            if let Some(frag) = self.queue.get(idx) {
                let flags = if frag.last { 1 } else { 0 };
                out.push(build_packet(
                    &self.key,
                    KIND_DATA,
                    frag.seq,
                    self.expect,
                    flags,
                    &frag.data,
                ));
                self.sent += 1;
            } else {
                break;
            }
        }
        if self.ack_due {
            self.ack_due = false;
            if out.is_empty() {
                out.push(build_packet(&self.key, KIND_ACK, 0, self.expect, 0, &[]));
            }
        }
        out
    }

    pub fn ping_packet(&self) -> Vec<u8> {
        build_packet(&self.key, KIND_PING, 0, self.expect, 0, &[])
    }
}

#[derive(Debug, Clone)]
pub enum DirectEvent {
    Gathered(Vec<String>),
    Open(String),
    Message(Vec<u8>),
    RoomAvailable,
    Down { reason: String, unsent: Vec<Vec<u8>> },
}

enum DirectCmd {
    Send(Vec<u8>),
    Stop,
}

/// Async handle to an active direct UDP path attempt/session.
pub struct DirectHandle {
    cmd_tx: mpsc::UnboundedSender<DirectCmd>,
    task: tokio::task::JoinHandle<()>,
}

impl DirectHandle {
    pub fn spawn(
        key: [u8; 32],
        peer_candidates: Vec<String>,
        stun_servers: Vec<String>,
    ) -> (Self, mpsc::UnboundedReceiver<DirectEvent>) {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (evt_tx, evt_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_direct(key, peer_candidates, stun_servers, cmd_rx, evt_tx));
        (Self { cmd_tx, task }, evt_rx)
    }

    pub fn send(&self, sealed_record: Vec<u8>) -> bool {
        self.cmd_tx.send(DirectCmd::Send(sealed_record)).is_ok()
    }

    pub fn stop(self) {
        let _ = self.cmd_tx.send(DirectCmd::Stop);
        self.task.abort();
    }
}

fn local_ipv4_candidates(port: u16) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            if let IpAddr::V4(v4) = iface.ip() {
                if v4.is_link_local() || v4.is_unspecified() {
                    continue;
                }
                let addr = format!("{v4}:{port}");
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
    }
    out
}

async fn run_direct(
    key: [u8; 32],
    peer_candidates: Vec<String>,
    stun_servers: Vec<String>,
    mut cmd_rx: mpsc::UnboundedReceiver<DirectCmd>,
    evt_tx: mpsc::UnboundedSender<DirectEvent>,
) {
    let sock = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => {
            let _ = evt_tx.send(DirectEvent::Down {
                reason: format!("UDP bind failed: {e}"),
                unsent: Vec::new(),
            });
            return;
        }
    };
    let local_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    let peers: Vec<SocketAddr> = peer_candidates
        .iter()
        .filter_map(|s| s.parse::<SocketAddrV4>().ok().map(SocketAddr::V4))
        .collect();

    let mut stun_ids = Vec::new();
    for server in &stun_servers {
        if let Ok(mut addrs) = tokio::net::lookup_host(server.as_str()).await {
            if let Some(addr) = addrs.find(|a| a.is_ipv4()) {
                let id = random_bytes::<12>();
                let req = stun_request(&id);
                stun_ids.push(id);
                let _ = sock.send_to(&req, addr).await;
            }
        }
    }

    let mut transport = DirectTransport::new(key);
    let mut mapped: Vec<String> = Vec::new();
    let mut gathered = false;
    let gather_deadline = if stun_servers.is_empty() {
        Instant::now()
    } else {
        Instant::now() + Duration::from_millis(1200)
    };
    let punch_until = Instant::now() + PUNCH_DURATION;
    let mut last_probe = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    let mut probes: VecDeque<(u32, Instant)> = VecDeque::new();
    let mut active_peer: Option<SocketAddr> = None;
    let mut last_heard = Instant::now();
    let mut last_ping = Instant::now();

    let mut tick = tokio::time::interval(Duration::from_millis(10));
    let mut buf = vec![0u8; 2048];

    loop {
        tokio::select! {
            recv = sock.recv_from(&mut buf) => {
                let (n, from) = match recv {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let raw = &buf[..n];
                if !raw.is_empty() && raw[0] < 2 {
                    if let Some(addr) = stun_mapped(raw, &stun_ids) {
                        let s = addr.to_string();
                        if !mapped.contains(&s) {
                            mapped.push(s);
                        }
                    }
                    continue;
                }
                let Some(pkt) = parse_packet(&key, raw) else {
                    continue;
                };
                let now = Instant::now();
                last_heard = now;
                match pkt.kind {
                    KIND_PROBE => {
                        let ack = build_packet(&key, KIND_PROBE_ACK, pkt.seq, 0, 0, &[]);
                        let _ = sock.send_to(&ack, from).await;
                    }
                    KIND_PROBE_ACK => {
                        if active_peer.is_none() {
                            if let Some((_, sent_at)) = probes.iter().find(|(seq, _)| *seq == pkt.seq) {
                                let rtt = now.duration_since(*sent_at);
                                transport.rtt = rtt;
                                transport.rto = Duration::from_secs_f64((rtt.as_secs_f64() * 3.0).clamp(0.15, 1.0));
                                active_peer = Some(from);
                                info!(peer = %from, rtt_ms = rtt.as_millis(), "direct UDP path opened");
                                let _ = evt_tx.send(DirectEvent::Open(from.to_string()));
                            }
                        }
                    }
                    _ => {
                        if active_peer.is_none() && pkt.kind == KIND_DATA {
                            active_peer = Some(from);
                            let _ = evt_tx.send(DirectEvent::Open(from.to_string()));
                        }
                        if active_peer.is_some() {
                            active_peer = Some(from);
                        }
                        for msg in transport.receive(&pkt, now) {
                            let _ = evt_tx.send(DirectEvent::Message(msg));
                        }
                        if let Some(to) = active_peer {
                            for out in transport.outgoing(now) {
                                let _ = sock.send_to(&out, to).await;
                                last_ping = now;
                            }
                            if transport.has_room() {
                                let _ = evt_tx.send(DirectEvent::RoomAvailable);
                            }
                        }
                    }
                }
            }
            maybe_cmd = cmd_rx.recv() => {
                match maybe_cmd {
                    Some(DirectCmd::Send(rec)) => {
                        transport.enqueue(rec);
                        if let Some(to) = active_peer {
                            let now = Instant::now();
                            for out in transport.outgoing(now) {
                                let _ = sock.send_to(&out, to).await;
                                last_ping = now;
                            }
                        }
                    }
                    Some(DirectCmd::Stop) | None => return,
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                if !gathered && (now >= gather_deadline || (!stun_ids.is_empty() && mapped.len() >= stun_ids.len())) {
                    gathered = true;
                    let mut cands = local_ipv4_candidates(local_port);
                    for m in &mapped {
                        if !cands.contains(m) {
                            cands.push(m.clone());
                        }
                    }
                    debug!(candidates = ?cands, "gathered direct UDP candidates");
                    let _ = evt_tx.send(DirectEvent::Gathered(cands));
                }

                if let Some(to) = active_peer {
                    for out in transport.outgoing(now) {
                        let _ = sock.send_to(&out, to).await;
                        last_ping = now;
                    }
                    if now.duration_since(last_ping) > PING_EVERY {
                        let _ = sock.send_to(&transport.ping_packet(), to).await;
                        last_ping = now;
                    }
                    if now.duration_since(last_heard) > SILENT_TIMEOUT {
                        let unsent = transport.take_unsent();
                        let _ = evt_tx.send(DirectEvent::Down {
                            reason: "nothing from the phone for 8 s".into(),
                            unsent,
                        });
                        return;
                    }
                    if transport.has_room() {
                        let _ = evt_tx.send(DirectEvent::RoomAvailable);
                    }
                } else {
                    if now > punch_until {
                        let unsent = transport.take_unsent();
                        let _ = evt_tx.send(DirectEvent::Down {
                            reason: "no answer to UDP probes (firewall or symmetric NAT)".into(),
                            unsent,
                        });
                        return;
                    }
                    if now.duration_since(last_probe) >= PROBE_EVERY && !peers.is_empty() {
                        last_probe = now;
                        let seq = u32::from_be_bytes(random_bytes::<4>());
                        probes.push_back((seq, now));
                        if probes.len() > 64 {
                            probes.pop_front();
                        }
                        let pkt = build_packet(&key, KIND_PROBE, seq, 0, 0, &[]);
                        for &peer in &peers {
                            let _ = sock.send_to(&pkt, peer).await;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_hmac_and_fragment_delivery() {
        let key = [42u8; 32];
        let mut tx = DirectTransport::new(key);
        let mut rx = DirectTransport::new(key);
        let payload = vec![0xAB; 3000]; // spans 3 fragments
        tx.enqueue(payload.clone());

        let now = Instant::now();
        let datagrams = tx.outgoing(now);
        assert_eq!(datagrams.len(), 3);

        let mut received = Vec::new();
        for d in datagrams {
            let parsed = parse_packet(&key, &d).unwrap();
            received.extend(rx.receive(&parsed, now));
        }
        assert_eq!(received, vec![payload]);
    }

    #[test]
    fn stun_xor_mapped_address_parses() {
        let tx_id = [0x11u8; 12];
        // XOR-MAPPED-ADDRESS for 203.0.113.5:54321
        let ip = u32::from(Ipv4Addr::new(203, 0, 113, 5)) ^ 0x2112_a442;
        let port = 54321u16 ^ 0x2112;
        let mut resp = vec![0x01, 0x01, 0x00, 0x0c, 0x21, 0x12, 0xa4, 0x42];
        resp.extend_from_slice(&tx_id);
        resp.extend_from_slice(&0x0020u16.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.push(0);
        resp.push(1);
        resp.extend_from_slice(&port.to_be_bytes());
        resp.extend_from_slice(&ip.to_be_bytes());

        let mapped = stun_mapped(&resp, &[tx_id]).unwrap();
        assert_eq!(mapped, SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), 54321));
    }
}
