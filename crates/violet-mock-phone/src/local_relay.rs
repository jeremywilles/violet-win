//! Optional local Chariot-compatible relay server (WebSocket + HTTP long-poll +
//! optional RFC 5389 UDP STUN) for completely offline localhost testing.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex, Notify};
use tokio_tungstenite::tungstenite::Message;
use tracing::info;

enum PeerSink {
    Ws(mpsc::UnboundedSender<Message>),
    Poll {
        id: String,
        queue: Arc<Mutex<VecDeque<(u8, Vec<u8>)>>>,
        notify: Arc<Notify>,
    },
}

impl PeerSink {
    async fn send(&self, opcode: u8, data: Vec<u8>) {
        match self {
            PeerSink::Ws(tx) => {
                let msg = if opcode == 1 {
                    Message::Text(String::from_utf8_lossy(&data).into_owned())
                } else {
                    Message::Binary(data)
                };
                let _ = tx.send(msg);
            }
            PeerSink::Poll { queue, notify, .. } => {
                queue.lock().await.push_back((opcode, data));
                notify.notify_waiters();
            }
        }
    }
}

#[derive(Default)]
struct RelayState {
    rooms: HashMap<String, HashMap<String, Arc<PeerSink>>>,
}

pub async fn run_local_relay(host: String, port: u16, poll_only: bool, stun_port: Option<u16>) {
    if let Some(sp) = stun_port {
        let h = host.clone();
        tokio::spawn(async move {
            run_stun(&h, sp).await;
        });
    }

    let listener = TcpListener::bind((host.as_str(), port))
        .await
        .expect("bind local relay");
    let local = listener.local_addr().unwrap();
    println!(
        "Local Chariot relay listening on http://{local} (mode: {})",
        if poll_only {
            "http-poll-only"
        } else {
            "websocket + http-poll"
        }
    );

    let state = Arc::new(Mutex::new(RelayState::default()));
    while let Ok((stream, addr)) = listener.accept().await {
        let st = state.clone();
        tokio::spawn(async move {
            handle_conn(stream, addr, st, poll_only).await;
        });
    }
}

async fn run_stun(host: &str, port: u16) {
    let sock = UdpSocket::bind((host, port)).await.expect("bind STUN UDP");
    println!("Local STUN responder listening on udp {host}:{port}");
    let mut buf = [0u8; 2048];
    while let Ok((n, from)) = sock.recv_from(&mut buf).await {
        if n < 20 || buf[0..2] != [0x00, 0x01] || buf[4..8] != [0x21, 0x12, 0xa4, 0x42] {
            continue;
        }
        let SocketAddr::V4(v4) = from else { continue };
        let xip = u32::from(*v4.ip()) ^ 0x2112_a442;
        let xport = v4.port() ^ 0x2112;
        let mut resp = vec![0x01, 0x01, 0x00, 0x0c];
        resp.extend_from_slice(&buf[4..20]);
        resp.extend_from_slice(&0x0020u16.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.push(0);
        resp.push(1);
        resp.extend_from_slice(&xport.to_be_bytes());
        resp.extend_from_slice(&xip.to_be_bytes());
        let _ = sock.send_to(&resp, from).await;
    }
}

async fn handle_conn(
    mut stream: TcpStream,
    addr: SocketAddr,
    state: Arc<Mutex<RelayState>>,
    poll_only: bool,
) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 16384 {
            return;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    if path == "/health" || path == "/" {
        let body = b"{\"ok\":true}";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.write_all(body).await;
        return;
    }

    if let Some(rest) = path.strip_prefix("/v1/pipe/") {
        if poll_only || method != "GET" {
            let _ = stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            return;
        }
        let Some((room, query)) = rest.split_once('?') else {
            return;
        };
        let Some(role) = query.strip_prefix("role=") else {
            return;
        };
        let Some(ws_key) = headers.get("sec-websocket-key") else {
            return;
        };
        let accept = ws_accept(ws_key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        if stream.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
        info!(room = &room[..8.min(room.len())], role, %addr, "ws connected");
        let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            stream,
            tokio_tungstenite::tungstenite::protocol::Role::Server,
            None,
        )
        .await;
        serve_ws(ws, state, room.to_string(), role.to_string()).await;
        return;
    }

    if let Some(rest) = path
        .strip_prefix("/v1/send/")
        .or_else(|| path.strip_prefix("/v1/recv/"))
    {
        let is_send = path.starts_with("/v1/send/");
        let Some((room, query)) = rest.split_once('?') else {
            return;
        };
        let mut role = "";
        let mut cid = "";
        for pair in query.split('&') {
            if let Some(v) = pair.strip_prefix("role=") {
                role = v;
            } else if let Some(v) = pair.strip_prefix("id=") {
                cid = v;
            }
        }
        let content_len: usize = headers
            .get("content-length")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut body = buf[header_end..].to_vec();
        while body.len() < content_len {
            let n = match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);

        let (sink, peer_to_notify) = {
            let mut st = state.lock().await;
            let slot = st.rooms.entry(room.to_string()).or_default();
            let need_new = match slot.get(role) {
                Some(s) => match s.as_ref() {
                    PeerSink::Poll { id, .. } => id != cid,
                    _ => true,
                },
                None => true,
            };
            let mut other_joined = None;
            if need_new {
                info!(room = &room[..8.min(room.len())], role, "http poll joined");
                let s = Arc::new(PeerSink::Poll {
                    id: cid.to_string(),
                    queue: Arc::new(Mutex::new(VecDeque::new())),
                    notify: Arc::new(Notify::new()),
                });
                slot.insert(role.to_string(), s.clone());
                let other_role = if role == "phone" { "mac" } else { "phone" };
                if let Some(other) = slot.get(other_role) {
                    other_joined = Some((s.clone(), other.clone()));
                }
                (s, other_joined)
            } else {
                (slot.get(role).unwrap().clone(), None)
            }
        };

        if let Some((a, b)) = peer_to_notify {
            a.send(1, b"{\"peer\":\"up\"}".to_vec()).await;
            b.send(1, b"{\"peer\":\"up\"}".to_vec()).await;
        }

        let out = if is_send {
            let other = {
                let st = state.lock().await;
                let other_role = if role == "phone" { "mac" } else { "phone" };
                st.rooms.get(room).and_then(|s| s.get(other_role)).cloned()
            };
            let mut at = 0;
            while at + 5 <= body.len() {
                let op = body[at];
                let len = u32::from_be_bytes([
                    body[at + 1],
                    body[at + 2],
                    body[at + 3],
                    body[at + 4],
                ]) as usize;
                if at + 5 + len > body.len() {
                    break;
                }
                if op == 2 {
                    if let Some(ref peer) = other {
                        peer.send(2, body[at + 5..at + 5 + len].to_vec()).await;
                    }
                }
                at += 5 + len;
            }
            Vec::new()
        } else {
            let PeerSink::Poll { queue, notify, .. } = sink.as_ref() else {
                return;
            };
            let deadline = Instant::now() + Duration::from_secs(8);
            loop {
                {
                    let mut q = queue.lock().await;
                    if !q.is_empty() {
                        let mut encoded = Vec::new();
                        while let Some((op, data)) = q.pop_front() {
                            encoded.push(op);
                            encoded.extend_from_slice(&(data.len() as u32).to_be_bytes());
                            encoded.extend_from_slice(&data);
                        }
                        break encoded;
                    }
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break Vec::new();
                }
                let _ = tokio::time::timeout(rem, notify.notified()).await;
            }
        };

        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            out.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.write_all(&out).await;
    }
}

async fn serve_ws(
    ws: tokio_tungstenite::WebSocketStream<TcpStream>,
    state: Arc<Mutex<RelayState>>,
    room: String,
    role: String,
) {
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    let sink = Arc::new(PeerSink::Ws(tx));

    let other_opt = {
        let mut st = state.lock().await;
        let slot = st.rooms.entry(room.clone()).or_default();
        slot.insert(role.clone(), sink.clone());
        let other_role = if role == "phone" { "mac" } else { "phone" };
        slot.get(other_role).cloned()
    };

    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if ws_tx.send(msg).await.is_err() {
                break;
            }
        }
    });

    if let Some(other) = other_opt {
        sink.send(1, b"{\"peer\":\"up\"}".to_vec()).await;
        other.send(1, b"{\"peer\":\"up\"}".to_vec()).await;
    }

    while let Some(Ok(msg)) = ws_rx.next().await {
        match msg {
            Message::Binary(data) => {
                let other = {
                    let st = state.lock().await;
                    let other_role = if role == "phone" { "mac" } else { "phone" };
                    st.rooms.get(&room).and_then(|s| s.get(other_role)).cloned()
                };
                if let Some(peer) = other {
                    peer.send(2, data).await;
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    writer.abort();
    let other_left = {
        let mut st = state.lock().await;
        let mut notify_peer = None;
        if let Some(slot) = st.rooms.get_mut(&room) {
            if slot.get(&role).is_some_and(|s| Arc::ptr_eq(s, &sink)) {
                slot.remove(&role);
                let other_role = if role == "phone" { "mac" } else { "phone" };
                notify_peer = slot.get(other_role).cloned();
            }
            if slot.is_empty() {
                st.rooms.remove(&room);
            }
        }
        notify_peer
    };
    if let Some(peer) = other_left {
        peer.send(1, b"{\"peer\":\"down\"}".to_vec()).await;
    }
}

fn ws_accept(key: &str) -> String {
    let mut input = key.as_bytes().to_vec();
    input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    b64_standard(&sha1_bytes(&input))
}

fn sha1_bytes(msg: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (msg.len() as u64) * 8;
    let mut padded = msg.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, v) in [h0, h1, h2, h3, h4].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

fn b64_standard(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}
